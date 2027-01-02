// What JWT libraries the detector only knew by name do with ML-DSA-65.
//
//   node src/harness/libraries.ts [--dir <directory with the libraries installed>]
//
// Without --dir, the pinned versions below are installed with npm into a temporary
// directory, so the project's own dependencies are not involved. Two questions each:
//   accept-new  The issuer adds an ML-DSA key to its JWKS and keeps signing RS256.
//               Does an RS256 token still verify? (Only for libraries that read a JWKS.)
//   emit-new    An ML-DSA-65 token, with the library set up to expect it where it can be.
// Tokens are signed with node:crypto, not with any library under test.
import { execFileSync } from 'node:child_process';
import { constants, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign as nodeSign, verify as nodeVerify, type KeyObject } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const PINNED: Record<string, string> = {
  'openid-client': '6.9.1',
  'openid-client5': 'npm:openid-client@5.7.1',
  oauth4webapi: '3.8.9',
  'express-oauth2-jwt-bearer': '1.11.0',
  'google-auth-library': '10.9.1',
  '@okta/jwt-verifier': '4.0.2',
  '@clerk/backend': '2.36.0',
  '@fastify/jwt': '10.2.10',
  'fastify-jwt-v9': 'npm:@fastify/jwt@9.1.0',
  hono: '5.0.8',
  'hono-v4': 'npm:hono@4.13.28',
  fastify: '5.12.10',
  'koa-jwt': '4.0.4',
  jws: '4.0.1',
  'node-jose': '2.2.0',
  jsrsasign: '11.1.5',
  'jwt-simple': '0.5.6',
  njwt: '2.0.1',
  '@tsndr/cloudflare-worker-jwt': '3.2.4',
  'next-auth': '4.24.15',
  'next-auth5': 'npm:next-auth@5.0.0-beta.32',
  'keycloak-connect': '26.1.1',
  'firebase-admin': '14.7.0',
  'better-auth': '1.7.31',
  '@azure/msal-node': '7.2.5',
  'supertokens-node': '24.1.0',
  // next-auth's peer dependencies, so npm does not pick versions on its own.
  next: '16.5.3',
  react: '19.3.1',
  'react-dom': '19.3.1',
};

const args = process.argv.slice(2);
const dirFlag = args.indexOf('--dir');
let dir = dirFlag >= 0 ? args[dirFlag + 1]! : '';
if (!dir) {
  dir = mkdtempSync(join(tmpdir(), 'pqrollout-libs-'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'libs', private: true }));
  const specs = Object.entries(PINNED).map(([name, v]) => (v.startsWith('npm:') ? `${name}@${v}` : `${name}@${v}`));
  // npm is a .cmd on Windows, which execFile cannot start without a shell.
  execFileSync(`npm install --no-audit --no-fund --silent ${specs.join(' ')}`, { cwd: dir, shell: true, stdio: 'inherit' });
}
const req = createRequire(join(dir, 'package.json'));
const pkgJson = (path: string) => JSON.parse(readFileSync(join(dir, 'node_modules', path, 'package.json'), 'utf8'));
const versionOf = (name: string) => pkgJson(name).version as string;
/** Loads a package as `parent` would see it (its own nested copy first), or from the top. */
const load = async (name: string, parent?: string) => {
  const r = parent ? createRequire(join(dir, 'node_modules', parent, 'package.json')) : req;
  try {
    return r(name);
  } catch (e) {
    if ((e as { code?: string }).code !== 'ERR_REQUIRE_ESM') throw e;
    return import(pathToFileURL(r.resolve(name)).href);
  }
};
/** A file inside a package that its exports do not list. */
const internal = (pkg: string, file: string) => req(join(dir, 'node_modules', pkg, file));
/** The jose a package resolves to, if it uses one. */
const joseUnder = (name: string): string | undefined => {
  const deps = { ...pkgJson(name).dependencies };
  if (!deps.jose) return undefined;
  // Its own nested copy first, then the hoisted one.
  for (const p of [`${name}/node_modules/jose`, 'jose']) {
    try {
      return pkgJson(p).version;
    } catch {
      // not there
    }
  }
  return undefined;
};

// ---- keys, JWKS, tokens ----
const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
let pq: { privateKey: KeyObject; publicKey: KeyObject } | undefined;
try {
  pq = generateKeyPairSync('ml-dsa-65');
} catch {
  // this runtime has no ML-DSA; every emit-new row will say so
}
const jwk = (k: KeyObject, kid: string, alg: string) => ({ ...(k.export({ format: 'jwk' }) as object), kid, alg, use: 'sig' });
// On a runtime without ML-DSA the JWKS still carries an ML-DSA-65 entry of the right shape
// (a 1,952-byte public key), so accept-new asks the same question everywhere.
const akp = (k: KeyObject | undefined) => (k ? jwk(k, 'mldsa65', 'ML-DSA-65') : { kty: 'AKP', alg: 'ML-DSA-65', kid: 'mldsa65', use: 'sig', pub: randomBytes(1952).toString('base64url') });
const JWKS = { keys: [jwk(rsa.publicKey, 'rsa', 'RS256'), akp(pq?.publicKey)] };
const CLASSICAL = { keys: [jwk(rsa.publicKey, 'rsa', 'RS256')] };
/** What the local issuer publishes: the mixed JWKS, or the RSA key only (the control). */
let served: 'mixed' | 'classical' = 'mixed';
const pem = (k: KeyObject) => k.export({ format: 'pem', type: 'spki' }) as string;
// The same on a runtime without ML-DSA, for issuers that publish PEM: an SPKI of the right
// shape (OID 2.16.840.1.101.3.4.3.18, a 1,952-byte key).
const fakeMlDsaPem = () => {
  const alg = Buffer.from('300b0609608648016503040312', 'hex');
  const bits = Buffer.concat([Buffer.from('038207a100', 'hex'), randomBytes(1952)]);
  const der = Buffer.concat([Buffer.from([0x30, 0x82, 0x07, 0xb2]), alg, bits]);
  return `-----BEGIN PUBLIC KEY-----\n${der.toString('base64').replace(/.{64}/g, '$&\n')}\n-----END PUBLIC KEY-----\n`;
};
const ML_DSA_PEM = pq ? pem(pq.publicKey) : fakeMlDsaPem();
/** kid → PEM, the shape Google publishes its certificates in. */
const pemMap = () => ({ rsa: pem(rsa.publicKey), ...(served === 'mixed' ? { mldsa65: ML_DSA_PEM } : {}) });

const CLIENT_ID = 'harness-client';
const AUDIENCE = 'api://harness';
const b64 = (x: object) => Buffer.from(JSON.stringify(x)).toString('base64url');
/** When set, every token signed here has a damaged signature (its first byte changed). */
let corrupt = false;
const signature = (sig: Buffer) => {
  const s = sig.toString('base64url');
  return corrupt ? (s[0] === 'A' ? 'B' : 'A') + s.slice(1) : s;
};
function token(alg: 'RS256' | 'ML-DSA-65', issuer: string, opts: { typ?: string; aud?: string | string[]; extra?: object } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg, kid: alg === 'RS256' ? 'rsa' : 'mldsa65', typ: opts.typ ?? 'JWT' };
  const claims = {
    iss: issuer,
    sub: 'user-1',
    aud: opts.aud ?? CLIENT_ID,
    azp: CLIENT_ID,
    client_id: CLIENT_ID,
    iat: now - 5,
    nbf: now - 5,
    exp: now + 600,
    jti: randomUUID(),
    ...opts.extra,
  };
  const input = `${b64(header)}.${b64(claims)}`;
  const key = alg === 'RS256' ? rsa.privateKey : pq!.privateKey;
  const sig = nodeSign(alg === 'RS256' ? 'sha256' : null, Buffer.from(input), key);
  return `${input}.${signature(sig)}`;
}

// ---- a local issuer: discovery documents, the JWKS, a token endpoint ----
/** What the token endpoint hands out as the ID token; set by the check that is running. */
let idTokenToIssue = '';
const server = createServer((rq, rs) => {
  const base = `http://${rq.headers.host}`;
  const path = new URL(rq.url ?? '/', base).pathname;
  const meta = { issuer: base, jwks_uri: `${base}/jwks.json`, token_endpoint: `${base}/token`, authorization_endpoint: `${base}/auth`, userinfo_endpoint: `${base}/userinfo`, id_token_signing_alg_values_supported: ['RS256', 'ML-DSA-65'] };
  const body =
    path === '/jwks.json' || path === '/v1/keys' || path === '/.well-known/jwks.json' || path.endsWith('/protocol/openid-connect/certs') ? (served === 'mixed' ? JWKS : CLASSICAL)
      : path === '/x509' ? pemMap()
        : path === '/token' ? { access_token: 'at', token_type: 'Bearer', expires_in: 300, id_token: idTokenToIssue }
          : path === '/userinfo' ? { sub: 'user-1' }
            : path.endsWith('/.well-known/openid-configuration') || path.endsWith('/.well-known/oauth-authorization-server') ? meta
              : undefined;
  rs.writeHead(body ? 200 : 404, { 'content-type': 'application/json' });
  rs.end(JSON.stringify(body ?? { error: 'not found' }));
});
await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
const ISSUER = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

// ---- one check per library ----
type Outcome = 'accept' | string;
interface Check {
  library: string;
  /** The installed name, where it is not `library`: another version of it, or the package it is part of. */
  pkg?: string;
  /** How the library is wired, in a few words. */
  setup: string;
  readsJwks: boolean;
  /** The library signs and the token is checked here, so a damaged signature asks nothing of it. */
  issues?: true;
  run(alg: 'RS256' | 'ML-DSA-65'): Promise<void>;
}

const checks: Check[] = [
  {
    library: 'openid-client',
    // By default the ID token from the token endpoint is trusted on TLS and its signature is not
    // checked; enableNonRepudiationChecks makes it checked against the JWKS.
    setup: 'authorizationCodeGrant with enableNonRepudiationChecks, JWKS from discovery',
    readsJwks: true,
    async run(alg) {
      const client = await load('openid-client');
      const config = new client.Configuration(
        { issuer: ISSUER, jwks_uri: `${ISSUER}/jwks.json`, token_endpoint: `${ISSUER}/token` },
        CLIENT_ID,
        { id_token_signed_response_alg: alg },
        client.None(),
      );
      client.allowInsecureRequests(config);
      client.enableNonRepudiationChecks(config);
      const id = token(alg, ISSUER);
      // The token endpoint answers from here; the JWKS is fetched from the local server.
      config[client.customFetch] = async (url: string, options: RequestInit) =>
        new URL(url).pathname === '/token'
          ? new Response(JSON.stringify({ access_token: 'at', token_type: 'Bearer', id_token: id }), { status: 200, headers: { 'content-type': 'application/json' } })
          : fetch(url, options);
      await client.authorizationCodeGrant(config, new URL('http://rp.test/cb?code=abc'), { idTokenExpected: true });
    },
  },
  {
    library: 'openid-client5',
    setup: 'Client#validateIdToken, JWKS from the issuer metadata',
    readsJwks: true,
    async run(alg) {
      const { Issuer, TokenSet } = await load('openid-client5');
      const issuer = new Issuer({ issuer: ISSUER, jwks_uri: `${ISSUER}/jwks.json` });
      const client = new issuer.Client({ client_id: CLIENT_ID, client_secret: 's', id_token_signed_response_alg: alg });
      await client.validateIdToken(new TokenSet({ id_token: token(alg, ISSUER), access_token: 'at' }));
    },
  },
  {
    library: 'oauth4webapi',
    setup: 'validateJwtAccessToken, JWKS from the server metadata',
    readsJwks: true,
    async run(alg) {
      const oauth = await load('oauth4webapi');
      const as = { issuer: ISSUER, jwks_uri: `${ISSUER}/jwks.json` };
      const request = new Request('http://rs.test/resource', { headers: { authorization: `Bearer ${token(alg, ISSUER, { typ: 'at+jwt', aud: AUDIENCE })}` } });
      await oauth.validateJwtAccessToken(as, request, AUDIENCE, { [oauth.allowInsecureRequests]: true, signingAlgorithms: [alg] });
    },
  },
  {
    library: 'express-oauth2-jwt-bearer',
    setup: 'auth() middleware with issuer and jwksUri',
    readsJwks: true,
    async run(alg) {
      const { auth } = await load('express-oauth2-jwt-bearer');
      const mw = auth({ issuer: ISSUER, jwksUri: `${ISSUER}/jwks.json`, audience: AUDIENCE, tokenSigningAlg: alg });
      const host = 'rs.test';
      const rq = { method: 'GET', url: '/resource', originalUrl: '/resource', protocol: 'http', hostname: host, headers: { host, authorization: `Bearer ${token(alg, ISSUER, { aud: AUDIENCE })}` }, query: {}, body: {}, is: () => false, get: (h: string) => (h.toLowerCase() === 'host' ? host : undefined) };
      await new Promise<void>((resolve, reject) => mw(rq, { set() {}, status() { return this; } }, (err?: unknown) => (err ? reject(err) : resolve())));
    },
  },
  {
    library: '@okta/jwt-verifier',
    setup: 'verifyAccessToken, JWKS at issuer/v1/keys',
    readsJwks: true,
    async run(alg) {
      const OktaJwtVerifier = await load('@okta/jwt-verifier');
      const v = new OktaJwtVerifier({ issuer: ISSUER, testing: { disableHttpsCheck: true } });
      await v.verifyAccessToken(token(alg, ISSUER, { aud: AUDIENCE, extra: { cid: CLIENT_ID } }), AUDIENCE);
    },
  },
  {
    library: 'google-auth-library',
    setup: 'OAuth2Client#verifySignedJwtWithCertsAsync, certificates by kid',
    readsJwks: true,
    async run(alg) {
      const { OAuth2Client } = await load('google-auth-library');
      await new OAuth2Client().verifySignedJwtWithCertsAsync(token(alg, ISSUER), pemMap(), CLIENT_ID, [ISSUER]);
    },
  },
  {
    library: 'node-jose',
    setup: 'JWK.asKeyStore(JWKS), JWS.createVerify',
    readsJwks: true,
    async run(alg) {
      const nodeJose = await load('node-jose');
      const store = await nodeJose.JWK.asKeyStore(served === 'mixed' ? JWKS : CLASSICAL);
      await nodeJose.JWS.createVerify(store, { algorithms: [alg] }).verify(token(alg, ISSUER));
    },
  },
  {
    library: '@clerk/backend',
    setup: 'verifyToken with jwtKey (PEM)',
    readsJwks: false,
    async run(alg) {
      const { verifyToken } = await load('@clerk/backend');
      const key = alg === 'RS256' ? rsa.publicKey : pq!.publicKey;
      const r = await verifyToken(token(alg, ISSUER), { jwtKey: pem(key), authorizedParties: [CLIENT_ID] });
      if (r?.errors?.length) throw r.errors[0];
    },
  },
  ...['@fastify/jwt', 'fastify-jwt-v9'].map((pkg): Check => ({
    library: '@fastify/jwt',
    pkg,
    setup: 'fastify.jwt.verify with a public key',
    readsJwks: false,
    async run(alg) {
      const fastify = (await load('fastify')).default ?? (await load('fastify'));
      const app = fastify();
      const key = alg === 'RS256' ? rsa.publicKey : pq!.publicKey;
      app.register(await load(pkg), { secret: { public: pem(key), private: 'unused' }, verify: { algorithms: [alg] } });
      await app.ready();
      app.jwt.verify(token(alg, ISSUER));
      await app.close();
    },
  })),
  ...['hono', 'hono-v4'].flatMap((pkg): Check[] => [
    {
      library: 'hono/jwt',
      pkg,
      setup: 'verify with a public key (PEM)',
      readsJwks: false,
      async run(alg) {
        const { verify } = await load(`${pkg}/jwt`);
        await verify(token(alg, ISSUER), pem(alg === 'RS256' ? rsa.publicKey : pq!.publicKey), alg);
      },
    },
    {
      library: 'hono/jwk',
      pkg,
      setup: 'jwk middleware with jwks_uri',
      readsJwks: true,
      async run(alg) {
        const [{ Hono }, { jwk: middleware }] = [await load(pkg), await load(`${pkg}/jwk`)];
        const app = new Hono();
        app.use('*', middleware({ jwks_uri: `${ISSUER}/jwks.json`, alg: [alg] }));
        app.get('/', (c: { text(s: string): unknown }) => c.text('ok'));
        const r = await app.request('/', { headers: { authorization: `Bearer ${token(alg, ISSUER)}` } });
        if (r.status !== 200) throw new Error(`${r.status} ${r.headers.get('www-authenticate') ?? ''}`);
      },
    },
  ]),
  {
    library: 'koa-jwt',
    setup: 'middleware with a public key',
    readsJwks: false,
    async run(alg) {
      const koaJwt = await load('koa-jwt');
      const key = alg === 'RS256' ? rsa.publicKey : pq!.publicKey;
      const mw = koaJwt({ secret: pem(key), algorithms: [alg], debug: true });
      const ctx = { header: { authorization: `Bearer ${token(alg, ISSUER)}` }, headers: { authorization: `Bearer ${token(alg, ISSUER)}` }, state: {}, cookies: { get: () => undefined }, throw: (status: number, msg: string) => { throw new Error(`${status} ${msg}`); } };
      await mw(ctx, async () => {});
    },
  },
  {
    library: 'jws',
    setup: 'jws.verify with a public key',
    readsJwks: false,
    async run(alg) {
      const jws = await load('jws');
      const key = alg === 'RS256' ? rsa.publicKey : pq!.publicKey;
      if (!jws.verify(token(alg, ISSUER), alg, pem(key))) throw new Error('signature rejected');
    },
  },
  {
    library: 'jsrsasign',
    setup: 'KJUR.jws.JWS.verifyJWT with a public key',
    readsJwks: false,
    async run(alg) {
      const { KJUR, KEYUTIL } = await load('jsrsasign');
      const key = KEYUTIL.getKey(pem(alg === 'RS256' ? rsa.publicKey : pq!.publicKey));
      if (!KJUR.jws.JWS.verifyJWT(token(alg, ISSUER), key, { alg: [alg] })) throw new Error('signature rejected');
    },
  },
  {
    library: 'jwt-simple',
    setup: 'jwt.decode with a public key',
    readsJwks: false,
    async run(alg) {
      const jwt = await load('jwt-simple');
      jwt.decode(token(alg, ISSUER), pem(alg === 'RS256' ? rsa.publicKey : pq!.publicKey), false, alg);
    },
  },
  {
    library: 'njwt',
    setup: 'nJwt.verify with a public key',
    readsJwks: false,
    async run(alg) {
      const nJwt = await load('njwt');
      nJwt.verify(token(alg, ISSUER), pem(alg === 'RS256' ? rsa.publicKey : pq!.publicKey), alg);
    },
  },
  {
    library: '@tsndr/cloudflare-worker-jwt',
    setup: 'jwt.verify with a public JWK',
    readsJwks: false,
    async run(alg) {
      const mod = await load('@tsndr/cloudflare-worker-jwt');
      const jwt = mod.default ?? mod;
      const key = alg === 'RS256' ? jwk(rsa.publicKey, 'rsa', alg) : jwk(pq!.publicKey, 'mldsa65', alg);
      const ok = await jwt.verify(token(alg, ISSUER), key, { algorithm: alg, throwError: true });
      if (!ok) throw new Error('signature rejected');
    },
  },
  {
    library: 'next-auth',
    setup: 'AuthHandler sign-in and callback, OIDC provider from discovery (openid-client 5 underneath)',
    readsJwks: true,
    async run(alg) {
      const { AuthHandler } = internal('next-auth', 'core/index.js');
      process.env.NEXTAUTH_URL = 'http://rp.test/api/auth';
      let failure: unknown;
      const options = {
        secret: 'h'.repeat(32),
        providers: [{ id: 'harness', name: 'Harness', type: 'oauth', wellKnown: `${ISSUER}/.well-known/openid-configuration`, idToken: true, checks: ['pkce'], clientId: CLIENT_ID, clientSecret: 's', authorization: { params: { scope: 'openid' } }, client: { id_token_signed_response_alg: alg }, profile: (p: { sub: string }) => ({ id: p.sub }) }],
        logger: { error: (_code: string, meta: unknown) => { failure ??= (meta as { error?: unknown })?.error ?? meta; }, warn() {}, debug() {} },
      };
      const jar = new Map<string, string>();
      const call = async (rq: object) => {
        const r = await AuthHandler({ req: { headers: { host: 'rp.test' }, query: {}, body: {}, ...rq, cookies: Object.fromEntries(jar) }, options });
        for (const c of r.cookies ?? []) jar.set(c.name, c.value);
        return r;
      };
      const { csrfToken } = (await call({ action: 'csrf', method: 'GET' })).body;
      await call({ action: 'signin', providerId: 'harness', method: 'POST', body: { csrfToken, callbackUrl: 'http://rp.test/' } });
      idTokenToIssue = token(alg, ISSUER);
      const r = await call({ action: 'callback', providerId: 'harness', method: 'GET', query: { code: 'abc' } });
      if (![...jar.keys()].some((k) => k.includes('session-token'))) throw failure ?? new Error(`no session; redirected to ${r.redirect}`);
    },
  },
  {
    library: 'next-auth5',
    setup: '@auth/core Auth() sign-in and callback, OIDC provider from discovery (oauth4webapi underneath)',
    readsJwks: true,
    async run(alg) {
      const { Auth } = await load('@auth/core', 'next-auth5');
      let failure: unknown;
      const config = {
        basePath: '/auth',
        secret: 'h'.repeat(32),
        trustHost: true,
        providers: [{ id: 'harness', name: 'Harness', type: 'oidc', issuer: ISSUER, clientId: CLIENT_ID, clientSecret: 's', checks: ['pkce'], client: { id_token_signed_response_alg: alg } }],
        logger: { error: (e: unknown) => { failure ??= e; }, warn() {}, debug() {} },
      };
      const jar = new Map<string, string>();
      const send = async (url: string, init: RequestInit = {}) => {
        const headers = new Headers(init.headers);
        headers.set('cookie', [...jar].map(([k, v]) => `${k}=${v}`).join('; '));
        const res: Response = await Auth(new Request(url, { ...init, headers }), config);
        for (const c of res.headers.getSetCookie()) {
          const kv = c.split(';')[0]!;
          jar.set(kv.slice(0, kv.indexOf('=')), kv.slice(kv.indexOf('=') + 1));
        }
        return res;
      };
      const { csrfToken } = await (await send('http://rp.test/auth/csrf')).json();
      await send('http://rp.test/auth/signin/harness', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ csrfToken, callbackUrl: 'http://rp.test/' }) });
      idTokenToIssue = token(alg, ISSUER);
      const res = await send('http://rp.test/auth/callback/harness?code=abc');
      if (![...jar.keys()].some((k) => k.includes('session-token'))) {
        const e = failure as { cause?: { err?: unknown } } | undefined;
        throw e?.cause?.err ?? failure ?? new Error(`no session; redirected to ${res.headers.get('location')}`);
      }
    },
  },
  {
    library: 'keycloak-connect',
    setup: 'grantManager.validateToken, keys from the realm certs endpoint',
    readsJwks: true,
    async run(alg) {
      const Keycloak = await load('keycloak-connect');
      const Token = internal('keycloak-connect', 'middleware/auth-utils/token.js');
      const realm = `${ISSUER}/realms/harness`;
      const kc = new Keycloak({}, { realm: 'harness', 'auth-server-url': ISSUER, resource: CLIENT_ID, 'bearer-only': true });
      await kc.grantManager.validateToken(new Token(token(alg, realm, { extra: { typ: 'Bearer' } }), CLIENT_ID), 'Bearer');
    },
  },
  {
    library: 'firebase-admin',
    setup: 'the verifier behind verifyIdToken, with its certificate URL pointed at the local issuer',
    readsJwks: true,
    async run(alg) {
      const { initializeApp, deleteApp } = await load('firebase-admin/app');
      const { FirebaseTokenVerifier, ID_TOKEN_INFO } = internal('firebase-admin', 'lib/auth/token-verifier.js');
      const project = 'harness-project';
      const app = initializeApp({ projectId: project }, randomUUID());
      try {
        const verifier = new FirebaseTokenVerifier(`${ISSUER}/x509`, 'https://securetoken.google.com/', ID_TOKEN_INFO, app);
        await verifier.verifyJWT(token(alg, `https://securetoken.google.com/${project}`, { aud: project, extra: { auth_time: Math.floor(Date.now() / 1000) - 5 } }), false);
      } finally {
        await deleteApp(app);
      }
    },
  },
  {
    library: 'supertokens-node',
    setup: 'Session.getSessionWithoutRequestResponse, keys from the core JWKS',
    readsJwks: true,
    async run(alg) {
      const st = await load('supertokens-node');
      const Session = await load('supertokens-node/recipe/session');
      if (!supertokensReady) {
        st.init({ supertokens: { connectionURI: ISSUER }, appInfo: { appName: 'harness', apiDomain: 'http://rs.test', websiteDomain: 'http://rp.test' }, recipeList: [Session.init({ useDynamicAccessTokenSigningKey: false })] });
        supertokensReady = true;
      }
      // Each run fetches the JWKS again, as a fresh process would.
      internal('supertokens-node', 'lib/build/combinedRemoteJWKSet.js').resetCombinedJWKS();
      const now = Math.floor(Date.now() / 1000);
      const header = { alg, typ: 'JWT', version: '5', kid: alg === 'RS256' ? 'rsa' : 'mldsa65' };
      const claims = { iss: `${ISSUER}/auth/st`, sub: 'user-1', rsub: 'user-1', tId: 'public', sessionHandle: randomUUID(), refreshTokenHash1: 'h', parentRefreshTokenHash1: null, antiCsrfToken: null, iat: now - 5, exp: now + 600 };
      const input = `${b64(header)}.${b64(claims)}`;
      const sig = nodeSign(alg === 'RS256' ? 'sha256' : null, Buffer.from(input), alg === 'RS256' ? rsa.privateKey : pq!.privateKey);
      // Its error says only "Failed to verify access token"; the reason goes to its debug log.
      const logger = internal('supertokens-node', 'lib/build/logger.js');
      let reason = '';
      logger.logDebugMessage = (m: string) => { if (m.includes('validation failed')) reason = m.replace(/^.*validation failed - /, ''); };
      try {
        await Session.getSessionWithoutRequestResponse(`${input}.${signature(sig)}`, undefined, { antiCsrfCheck: false });
      } catch (e) {
        throw reason ? new Error(reason) : e;
      }
    },
  },
  // Issuers: the library signs; the token is checked here with node:crypto.
  {
    library: 'better-auth',
    setup: 'jwt plugin keyPairConfig, signJWT; checked against getJwks with node:crypto',
    readsJwks: false,
    issues: true,
    async run(alg) {
      const { betterAuth } = await load('better-auth');
      const { jwt } = await load('better-auth/plugins/jwt');
      const { memoryAdapter } = await load('better-auth/adapters/memory');
      const auth = betterAuth({
        secret: 'h'.repeat(32),
        baseURL: 'http://rp.test',
        database: memoryAdapter({ user: [], session: [], account: [], verification: [], jwks: [] }),
        plugins: [jwt({ jwks: { keyPairConfig: alg === 'RS256' ? { alg: 'RS256', modulusLength: 2048 } : { alg } } })],
        logger: { disabled: true },
      });
      const { token: issued } = await auth.api.signJWT({ body: { payload: { sub: 'user-1', aud: AUDIENCE } } });
      const { keys } = await auth.api.getJwks();
      checkSigned(issued, alg, keys);
    },
  },
  {
    library: '@azure/msal-node',
    setup: 'ClientAssertion.fromCertificateWithSha256Thumbprint with the private key; checked with node:crypto',
    readsJwks: false,
    issues: true,
    async run(alg) {
      const { ClientAssertion, CryptoProvider } = await load('@azure/msal-node');
      const keys = alg === 'RS256' ? rsa : pq!;
      const privateKey = keys.privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
      const assertion = ClientAssertion.fromCertificateWithSha256Thumbprint('00'.repeat(32), privateKey).getJwt(new CryptoProvider(), CLIENT_ID, `${ISSUER}/token`);
      checkSigned(assertion, alg === 'RS256' ? 'PS256' : alg, [{ ...(keys.publicKey.export({ format: 'jwk' }) as object), kid: undefined }]);
    },
  },
];
let supertokensReady = false;

/** An issued token: its algorithm is the one asked for, and node:crypto verifies it with the published key. */
function checkSigned(jwt: string, alg: string, keys: Array<Record<string, unknown>>) {
  const [h, p, s] = jwt.split('.');
  const header = JSON.parse(Buffer.from(h!, 'base64url').toString());
  if (header.alg !== alg) throw new Error(`signed with ${header.alg}, not ${alg}`);
  const jwkKey = keys.find((k) => k.kid === undefined || k.kid === header.kid);
  if (!jwkKey) throw new Error(`no published key for kid ${header.kid}`);
  const key = createPublicKey({ key: jwkKey as import('node:crypto').JsonWebKey, format: 'jwk' });
  const data = Buffer.from(`${h}.${p}`);
  const sig = Buffer.from(s!, 'base64url');
  const ok =
    alg === 'RS256' ? nodeVerify('sha256', data, key, sig)
      : alg === 'PS256' ? nodeVerify('sha256', data, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, sig)
        : nodeVerify(null, data, key, sig);
  if (!ok) throw new Error('node:crypto does not verify the signature');
}

const short = (e: unknown) => String((e as Error)?.message ?? (e as { code?: string })?.code ?? e).replace(/\s+/g, ' ').slice(0, 110);
// A library that fails outside the promise it returned (a plugin loader, a timer) fails the
// check that is running, not the whole harness.
let failCurrent: ((e: unknown) => void) | undefined;
const stray = (e: unknown) => {
  if (failCurrent) return failCurrent(e);
  // Nothing is being checked: this is the harness's own failure.
  console.error(e);
  process.exit(1);
};
process.on('uncaughtException', stray);
process.on('unhandledRejection', stray);
const attempt = async (f: () => Promise<void>): Promise<Outcome> => {
  let timer: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      f(),
      new Promise((_, rej) => {
        failCurrent = rej;
        // Not unref'd: a check that hangs with nothing else pending must still end as a timeout.
        timer = setTimeout(() => rej(new Error('timed out after 10 s')), 10_000);
      }),
    ]);
    return 'accept';
  } catch (e) {
    return short(e);
  } finally {
    clearTimeout(timer);
    failCurrent = undefined;
  }
};

interface Row { library: string; version: string; jose?: string; setup: string; control: Outcome; badSignature: Outcome; acceptNew: Outcome; emitNew: Outcome }
const rows: Row[] = [];
// LIBS_ONLY=a,b runs those checks alone and writes nothing (for working on a check).
const only = process.env.LIBS_ONLY?.split(',');
for (const c of checks) {
  if (only && !only.includes(c.library)) continue;
  if (process.env.LIBS_DEBUG) console.error(`checking ${c.library}`);
  const pkg = c.pkg ?? c.library;
  const row: Row = { library: c.library.replace(/\d$/, ''), version: versionOf(pkg), setup: c.setup, control: '', badSignature: 'n/a (the library signs)', acceptNew: 'n/a (key given directly)', emitNew: '' };
  const jose = joseUnder(pkg);
  if (jose) row.jose = jose;
  // Control: an RS256 token with the RSA key only. If this fails, the setup is wrong, not ML-DSA.
  served = 'classical';
  row.control = await attempt(() => c.run('RS256'));
  // The control with a damaged signature: a library that accepts it is not checking signatures
  // on this path, and its accept-new and emit-new say nothing about verifying ML-DSA.
  if (!c.issues) {
    corrupt = true;
    const bad = await attempt(() => c.run('RS256'));
    corrupt = false;
    row.badSignature = bad === 'accept' ? 'accepts (ID token signature not checked, see below)' : 'rejects';
  }
  served = 'mixed';
  if (c.readsJwks) row.acceptNew = await attempt(() => c.run('RS256'));
  row.emitNew = pq ? await attempt(() => c.run('ML-DSA-65')) : 'runtime cannot create an ML-DSA key';
  rows.push(row);
}
server.close();
if (only) {
  console.log(JSON.stringify(rows, null, 2));
  process.exit(0);
}

const node = process.versions.node;
const major = node.split('.')[0];
const out = fileURLToPath(new URL(`../../results/libraries.node${major}`, import.meta.url));
writeFileSync(`${out}.json`, JSON.stringify({ node, openssl: process.versions.openssl, rows }, null, 2) + '\n');
const cell = (o: Outcome) => (o === 'accept' ? 'accept' : o.startsWith('n/a') || o.startsWith('runtime cannot') ? o : `**rejects**: ${o}`);
const md = [
  `# Libraries the detector only knew by name (Node ${node}, OpenSSL ${process.versions.openssl})`,
  '',
  'Generated by `npm run libraries`. Keys and tokens are generated fresh on every run, signed with node:crypto.',
  '',
  '`accept-new`: the JWKS holds an RSA key and an ML-DSA-65 key; an RS256 token. `emit-new`: an ML-DSA-65 token, the library set up to expect it where it can be.',
  '',
  '`control`: an RS256 token with only the RSA key published or given. It has to pass for the other columns to mean anything.',
  '',
  '`bad signature`: the control token with its signature damaged. A library that accepts it does not check signatures on this path, so an `accept` in its other columns means the algorithm is let through, not that an ML-DSA signature was verified.',
  '',
  'Where `bad signature` says the ID token signature is not checked, the path is an OpenID Connect sign-in that takes the ID token straight from the token endpoint over TLS. OpenID Connect Core 1.0, section 3.1.3.7, lets a client rely on TLS there in place of checking the token signature, so this is how the library is built, not a vulnerability found by this measurement.',
  '',
  '| library | version | jose underneath | setup | control | bad signature | accept-new | emit-new |',
  '|---|---|---|---|---|---|---|---|',
  ...rows.map((r) => `| ${r.library} | ${r.version} | ${r.jose ?? ''} | ${r.setup} | ${cell(r.control)} | ${r.badSignature} | ${cell(r.acceptNew)} | ${cell(r.emitNew)} |`),
  '',
];
writeFileSync(`${out}.md`, md.join('\n'));
console.log(md.join('\n'));
