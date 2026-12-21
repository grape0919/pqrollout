// Issuer side: can each library produce an ML-DSA-65 JWT, and can an OIDC
// server be configured with an AKP signing key?
//
// A token counts as issued only if node:crypto verifies its signature with the
// public key, independently of the library that made it.
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, verify, type KeyObject } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import type { AddressInfo } from 'node:net';

const ALG = 'ML-DSA-65';
const KID = 'mldsa65-2027';
const claims = { sub: 'user-1', iss: 'https://issuer.test', aud: 'api://harness' };

const version = (pkg: string) =>
  JSON.parse(readFileSync(new URL(`../../node_modules/${pkg}/package.json`, import.meta.url), 'utf8')).version as string;

interface Keys {
  privateKey?: KeyObject;
  publicKey?: KeyObject;
  privatePem?: string;
  privateJwk?: Record<string, unknown>;
  rsaPrivateJwk: Record<string, unknown>;
}

function makeKeys(): Keys {
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaPrivateJwk = { ...(rsa.privateKey.export({ format: 'jwk' }) as object), kid: 'rsa-2026', alg: 'RS256', use: 'sig' };
  try {
    const { privateKey, publicKey } = generateKeyPairSync('ml-dsa-65');
    return {
      privateKey,
      publicKey,
      privatePem: privateKey.export({ format: 'pem', type: 'pkcs8' }) as string,
      privateJwk: { ...(privateKey.export({ format: 'jwk' }) as object), kid: KID, alg: ALG, use: 'sig' },
      rsaPrivateJwk,
    };
  } catch {
    return { rsaPrivateJwk }; // runtime has no ML-DSA
  }
}

function check(token: unknown, publicKey: KeyObject): string {
  if (typeof token !== 'string') throw new Error(`library returned ${typeof token}, not a token`);
  const [h, p, s] = token.split('.');
  if (!h || !p || !s) throw new Error('not a compact JWS');
  const header = JSON.parse(Buffer.from(h, 'base64url').toString());
  if (header.alg !== ALG) throw new Error(`header alg is ${header.alg}`);
  if (!verify(null, Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s, 'base64url'))) {
    throw new Error('signature does not verify with node:crypto');
  }
  return `${token.length} bytes`;
}

interface Signer {
  name: string;
  pkg: string;
  sign(k: Required<Keys>): Promise<unknown>;
}

const joseSigner = (label: string, spec: string): Signer => ({
  name: label,
  pkg: spec,
  async sign(k) {
    const jose = await import(spec);
    return new jose.SignJWT(claims).setProtectedHeader({ alg: ALG, kid: KID }).setExpirationTime('1h').sign(k.privateKey);
  },
});

const signers: Signer[] = [
  joseSigner('jose v6 SignJWT', 'jose'),
  joseSigner('jose v5 SignJWT', 'jose5'),
  joseSigner('jose v4 SignJWT', 'jose4'),
  {
    name: 'jsonwebtoken.sign',
    pkg: 'jsonwebtoken',
    async sign(k) {
      const jwt = (await import('jsonwebtoken')).default;
      return jwt.sign(claims, k.privatePem, { algorithm: ALG as never, keyid: KID, expiresIn: '1h' });
    },
  },
  {
    name: '@nestjs/jwt JwtService.signAsync',
    pkg: '@nestjs/jwt',
    async sign(k) {
      const { JwtService } = await import('@nestjs/jwt');
      const svc = new JwtService({ privateKey: k.privatePem, signOptions: { algorithm: ALG as never, keyid: KID } });
      return svc.signAsync(claims);
    },
  },
  {
    name: 'fast-jwt createSigner',
    pkg: 'fast-jwt',
    async sign(k) {
      const { createSigner } = await import('fast-jwt');
      return createSigner({ key: k.privatePem, algorithm: ALG as never, kid: KID })(claims);
    },
  },
];

interface Row {
  subject: string;
  version: string;
  result: 'yes' | 'no';
  detail: string;
}

const short = (e: unknown) => String((e as Error)?.message ?? e).split('\n')[0]!.slice(0, 140);

async function runSigners(keys: Keys): Promise<Row[]> {
  const rows: Row[] = [];
  for (const s of signers) {
    const v = version(s.pkg);
    if (!keys.privateKey) {
      rows.push({ subject: s.name, version: v, result: 'no', detail: 'runtime cannot create an ML-DSA key' });
      continue;
    }
    try {
      const token = await s.sign(keys as Required<Keys>);
      rows.push({ subject: s.name, version: v, result: 'yes', detail: check(token, keys.publicKey!) });
    } catch (e) {
      rows.push({ subject: s.name, version: v, result: 'no', detail: short(e) });
    }
  }
  return rows;
}

// oidc-provider: does it start with an AKP signing key, and what does it advertise?
async function runOidcProvider(keys: Keys, pkg: string): Promise<Row[]> {
  const v = version(pkg);
  const rows: Row[] = [];
  const both = keys.privateJwk ? [keys.rsaPrivateJwk, keys.privateJwk] : [];
  const enable = { idTokenSigningAlgValues: ['RS256', ALG] };
  const variants: [string, Record<string, unknown>[], object?][] = [
    ['RSA key only (control)', [keys.rsaPrivateJwk]],
    ['RSA + ML-DSA-65 keys, default settings', both],
    ['RSA + ML-DSA-65 keys, ML-DSA-65 enabled in enabledJWA', both, enable],
    ['ML-DSA-65 key only, enabled in enabledJWA', keys.privateJwk ? [keys.privateJwk] : [], { idTokenSigningAlgValues: [ALG] }],
  ];
  const { default: Provider } = (await import(pkg)) as { default: any };
  for (const [label, jwks, enabledJWA] of variants) {
    const subject = `oidc-provider, ${label}`;
    if (!jwks.length) {
      rows.push({ subject, version: v, result: 'no', detail: 'runtime cannot create an ML-DSA key' });
      continue;
    }
    try {
      const server = createServer();
      await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
      const port = (server.address() as AddressInfo).port;
      const issuer = `http://127.0.0.1:${port}`;
      try {
        const provider = new Provider(issuer, { jwks: { keys: jwks }, clients: [], ...(enabledJWA ? { enabledJWA } : {}) });
        server.on('request', provider.callback());
        const meta = (await (await fetch(`${issuer}/.well-known/openid-configuration`)).json()) as Record<string, string[]>;
        const published = (await (await fetch(`${issuer}/jwks`)).json()) as { keys: { kty: string; alg?: string }[] };
        const algs = meta.id_token_signing_alg_values_supported ?? [];
        const ok = label.includes('control') ? algs.includes('RS256') : algs.includes(ALG);
        rows.push({
          subject,
          version: v,
          result: ok ? 'yes' : 'no',
          detail: `advertises id_token algs [${algs.join(', ')}]; JWKS publishes [${published.keys.map((x) => x.kty).join(', ')}]`,
        });
      } finally {
        server.close();
      }
    } catch (e) {
      rows.push({ subject, version: v, result: 'no', detail: short(e) });
    }
  }
  return rows;
}

// oidc-provider: does it actually issue tokens signed with the AKP key?
// Two paths: an ID token through a full authorization-code login (the built-in
// development login pages, driven over HTTP), and a JWT access token through
// the client-credentials grant.
async function runOidcIssue(keys: Keys, pkg: string): Promise<Row[]> {
  const v = version(pkg);
  const idRow = 'oidc-provider issues an ID token (authorization code flow)';
  const atRow = 'oidc-provider issues a JWT access token (client credentials)';
  if (!keys.privateJwk || !keys.publicKey) {
    return [idRow, atRow].map((subject) => ({ subject, version: v, result: 'no' as const, detail: 'runtime cannot create an ML-DSA key' }));
  }
  const { default: Provider } = (await import(pkg)) as { default: any };
  const server = createServer();
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const redirect = 'http://127.0.0.1:1/cb'; // never contacted: the redirect is read, not followed
  const resource = 'https://api.test';
  const rows: Row[] = [];
  try {
    const provider = new Provider(issuer, {
      jwks: { keys: [keys.rsaPrivateJwk, keys.privateJwk] },
      enabledJWA: { idTokenSigningAlgValues: ['RS256', ALG] },
      clients: [
        {
          client_id: 'web',
          client_secret: 'web-secret',
          redirect_uris: [redirect],
          grant_types: ['authorization_code'],
          response_types: ['code'],
          id_token_signed_response_alg: ALG,
        },
        { client_id: 'machine', client_secret: 'machine-secret', redirect_uris: [], response_types: [], grant_types: ['client_credentials'] },
      ],
      features: {
        clientCredentials: { enabled: true },
        resourceIndicators: {
          enabled: true,
          getResourceServerInfo: () => ({ scope: 'api:read', accessTokenFormat: 'jwt', jwt: { sign: { alg: ALG } } }),
        },
      },
    });
    server.on('request', provider.callback());
    // The relying-party path: jose v6 fetching the provider's own JWKS.
    const viaJwks = async (token: string, audience: string) => {
      const jose = await import('jose');
      try {
        const { protectedHeader } = await jose.jwtVerify(token, jose.createRemoteJWKSet(new URL(`${issuer}/jwks`)), {
          issuer, audience, algorithms: [ALG],
        });
        return `jose v6 verifies it through the provider's JWKS (kid ${protectedHeader.kid})`;
      } catch (e) {
        return `jose v6 does NOT verify it through the provider's JWKS: ${short(e)}`;
      }
    };

    // ---- ID token ----
    try {
      const jar = new Map<string, string>();
      const step = async (url: string, init: RequestInit = {}) => {
        const res = await fetch(url, {
          ...init,
          redirect: 'manual',
          headers: { ...(init.headers as object), cookie: [...jar].map(([k, val]) => `${k}=${val}`).join('; ') },
        });
        for (const c of res.headers.getSetCookie()) {
          const [pair] = c.split(';');
          const i = pair!.indexOf('=');
          jar.set(pair!.slice(0, i), pair!.slice(i + 1));
        }
        return res;
      };
      const next = (res: Response) => {
        const loc = res.headers.get('location');
        if (!loc) throw new Error(`expected a redirect, got ${res.status}`);
        return new URL(loc, issuer).href;
      };
      const form = (fields: Record<string, string>): RequestInit => ({
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(fields).toString(),
      });
      const verifier = randomBytes(32).toString('base64url');
      const challenge = createHash('sha256').update(verifier).digest('base64url');
      const auth = new URL(`${issuer}/auth`);
      auth.search = new URLSearchParams({
        client_id: 'web', response_type: 'code', scope: 'openid', redirect_uri: redirect,
        code_challenge: challenge, code_challenge_method: 'S256', state: 's',
      }).toString();
      let url = next(await step(auth.href)); // -> login page
      url = next(await step(url, form({ prompt: 'login', login: 'user-1', password: 'x' })));
      url = next(await step(url)); // resume -> consent page
      url = next(await step(url, form({ prompt: 'consent' })));
      url = next(await step(url)); // resume -> redirect back to the client
      const code = new URL(url).searchParams.get('code');
      if (!code) throw new Error(`no code in the final redirect: ${url.slice(0, 120)}`);
      const tokenRes = await fetch(`${issuer}/token`, {
        ...form({ grant_type: 'authorization_code', code, redirect_uri: redirect, code_verifier: verifier }),
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          authorization: `Basic ${Buffer.from('web:web-secret').toString('base64')}`,
        },
      });
      const body = (await tokenRes.json()) as { id_token?: string; error?: string; error_description?: string };
      if (!body.id_token) throw new Error(`token endpoint: ${body.error} ${body.error_description ?? ''}`);
      rows.push({ subject: idRow, version: v, result: 'yes', detail: `${check(body.id_token, keys.publicKey)}, verified with node:crypto; ${await viaJwks(body.id_token, 'web')}` });
    } catch (e) {
      rows.push({ subject: idRow, version: v, result: 'no', detail: short(e) });
    }

    // ---- JWT access token ----
    try {
      const res = await fetch(`${issuer}/token`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          authorization: `Basic ${Buffer.from('machine:machine-secret').toString('base64')}`,
        },
        body: new URLSearchParams({ grant_type: 'client_credentials', resource, scope: 'api:read' }).toString(),
      });
      const body = (await res.json()) as { access_token?: string; error?: string; error_description?: string };
      if (!body.access_token) throw new Error(`token endpoint: ${body.error} ${body.error_description ?? ''}`);
      rows.push({ subject: atRow, version: v, result: 'yes', detail: `${check(body.access_token, keys.publicKey)}, verified with node:crypto; ${await viaJwks(body.access_token, resource)}` });
    } catch (e) {
      rows.push({ subject: atRow, version: v, result: 'no', detail: short(e) });
    }
  } catch (e) {
    rows.push({ subject: 'oidc-provider issues tokens', version: v, result: 'no', detail: short(e) });
  } finally {
    server.close();
  }
  return rows;
}

const keys = makeKeys();
const silenced = console.warn;
console.warn = () => {}; // oidc-provider prints development-key notices
const rows = [...(await runSigners(keys))];
// The current release, and the earliest one whose source mentions ML-DSA.
for (const pkg of ['oidc-provider', 'oidc-provider950']) {
  rows.push(...(await runOidcProvider(keys, pkg)), ...(await runOidcIssue(keys, pkg)));
}
console.warn = silenced;

const major = process.versions.node.split('.')[0];
const md = [
  `# Issuer side: signing ${ALG} (Node ${process.versions.node}, OpenSSL ${process.versions.openssl})`,
  '',
  'A library row is "yes" only if node:crypto verifies the token it produced.',
  '',
  '| subject | version | result | detail |',
  '|---|---|---|---|',
  ...rows.map((r) => `| ${r.subject} | ${r.version} | ${r.result} | ${r.detail.replace(/\|/g, '\\|')} |`),
  '',
].join('\n');
mkdirSync(new URL('../../results/', import.meta.url), { recursive: true });
writeFileSync(new URL(`../../results/signers.node${major}.md`, import.meta.url), md);
writeFileSync(
  new URL(`../../results/signers.node${major}.json`, import.meta.url),
  JSON.stringify({ node: process.versions.node, openssl: process.versions.openssl, rows }, null, 2),
);
console.log(md);
process.exit(0);
