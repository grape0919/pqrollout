// Measures JWT size per signature algorithm and checks where those tokens stop
// fitting: the browser cookie limit (computed) and HTTP servers (sent for real).
//
//   node src/harness/token-size.ts
//   PQR_TARGETS="nginx=http://127.0.0.1:18081/,apache=http://127.0.0.1:18082/" node src/harness/token-size.ts
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { createServer, request } from 'node:http';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';

type Alg = 'ES256' | 'RS256' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
const ALGS: Alg[] = ['ES256', 'RS256', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

function keyFor(alg: Alg): KeyObject {
  switch (alg) {
    case 'ES256':
      return generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    case 'RS256':
      return generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    case 'ML-DSA-44':
      return generateKeyPairSync('ml-dsa-44').privateKey;
    case 'ML-DSA-65':
      return generateKeyPairSync('ml-dsa-65').privateKey;
    case 'ML-DSA-87':
      return generateKeyPairSync('ml-dsa-87').privateKey;
  }
}

// Payload profiles. Sizes are of the JSON before base64url.
const base = {
  iss: 'https://login.example.com/realms/prod',
  sub: '7c9e6679-7425-40de-944b-e07fc1f90ae7',
  aud: 'https://api.example.com',
  iat: 1797206400,
  exp: 1797207000,
};
const PROFILES: Record<string, Record<string, unknown>> = {
  // iss, sub, aud, iat, exp only.
  minimal: base,
  // A typical OAuth access token: scopes, client, session, a few roles.
  typical: {
    ...base,
    jti: '0b9f3c1e-5d2a-4c1b-9a67-2f1d3e4b5a6c',
    azp: 'web-frontend',
    sid: 'a3f1c2d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
    scope: 'openid profile email orders:read orders:write payments:read',
    email: 'jane.doe@example.com',
    name: 'Jane Doe',
    roles: ['customer', 'beta-tester'],
    tenant: 'acme-kr',
  },
  // An enterprise token carrying group and permission lists.
  heavy: {
    ...base,
    jti: '0b9f3c1e-5d2a-4c1b-9a67-2f1d3e4b5a6c',
    azp: 'backoffice',
    sid: 'a3f1c2d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
    scope: 'openid profile email offline_access',
    email: 'jane.doe@example.com',
    name: 'Jane Doe',
    groups: Array.from({ length: 20 }, (_, i) => `b1d2c3e4-0000-4000-8000-${String(i).padStart(12, '0')}`),
    permissions: Array.from({ length: 25 }, (_, i) => `resource-${i}:${i % 2 ? 'read' : 'write'}`),
  },
};

const b64u = (b: Buffer | string) => Buffer.from(b).toString('base64url');

function makeToken(alg: Alg, key: KeyObject, payload: Record<string, unknown>): string {
  const input = `${b64u(JSON.stringify({ alg, typ: 'JWT', kid: 'key-2027-01' }))}.${b64u(JSON.stringify(payload))}`;
  const data = Buffer.from(input);
  const sig =
    alg === 'ES256'
      ? sign('sha256', data, { key, dsaEncoding: 'ieee-p1363' })
      : alg === 'RS256'
        ? sign('sha256', data, key)
        : sign(null, data, key);
  return `${input}.${b64u(sig)}`;
}

// ---- how a token travels ----
const COOKIE_LIMIT = 4096; // bytes per cookie (name + value + attributes), RFC 6265 minimum that browsers enforce
const COOKIE_ATTRS = '; Path=/; HttpOnly; Secure; SameSite=Lax';

interface Carrier {
  id: string;
  describe: string;
  headers(token: string): Record<string, string>;
}
const CARRIERS: Carrier[] = [
  {
    id: 'bearer',
    describe: 'Authorization: Bearer <token>',
    headers: (t) => ({ authorization: `Bearer ${t}` }),
  },
  {
    id: 'cookie',
    describe: 'Cookie: session=<token>',
    headers: (t) => ({ cookie: `session=${t}` }),
  },
  {
    id: 'bearer+cookie',
    describe: 'access token in Authorization and an ID token of the same size in a cookie',
    headers: (t) => ({ authorization: `Bearer ${t}`, cookie: `id_token=${t}` }),
  },
];

function probe(url: string, headers: Record<string, string>): Promise<string> {
  return new Promise((resolve) => {
    const req = request(url, { method: 'GET', headers: { ...headers, connection: 'close' } }, (res) => {
      res.resume();
      res.on('end', () => resolve(String(res.statusCode)));
    });
    req.on('error', (e) => resolve(`error: ${(e as NodeJS.ErrnoException).code ?? e.message}`));
    req.setTimeout(5000, () => req.destroy(new Error('timeout')));
    req.end();
  });
}

// ---- targets ----
const local = createServer((_req, res) => res.writeHead(200).end('ok'));
await new Promise<void>((r) => local.listen(0, '127.0.0.1', r));
const targets: Record<string, string> = {
  [`node:http ${process.versions.node} (default)`]: `http://127.0.0.1:${(local.address() as AddressInfo).port}/`,
};
for (const pair of (process.env.PQR_TARGETS ?? '').split(',').filter(Boolean)) {
  const [name, url] = pair.split('=');
  if (name && url) targets[name] = url;
}

// ---- run ----
const out: string[] = [];
out.push(`# JWT size by signature algorithm (Node ${process.versions.node})`);
out.push('');
out.push('## Token size in bytes');
out.push('');
out.push(`| payload profile | payload JSON | ${ALGS.join(' | ')} |`);
out.push(`|---|---|${ALGS.map(() => '---').join('|')}|`);

const tokens: Record<string, Record<Alg, string>> = {};
const keys = Object.fromEntries(ALGS.map((a) => [a, keyFor(a)])) as Record<Alg, KeyObject>;
for (const [profile, payload] of Object.entries(PROFILES)) {
  tokens[profile] = Object.fromEntries(ALGS.map((a) => [a, makeToken(a, keys[a], payload)])) as Record<Alg, string>;
  out.push(
    `| ${profile} | ${JSON.stringify(payload).length} | ${ALGS.map((a) => tokens[profile]![a].length).join(' | ')} |`,
  );
}

out.push('');
out.push(`## Does it fit in one browser cookie? (computed against ${COOKIE_LIMIT} bytes)`);
out.push('');
out.push(`Cookie measured as \`session=<token>${COOKIE_ATTRS}\`.`);
out.push('');
out.push(`| payload profile | ${ALGS.join(' | ')} |`);
out.push(`|---|${ALGS.map(() => '---').join('|')}|`);
for (const profile of Object.keys(PROFILES)) {
  const cells = ALGS.map((a) => {
    const size = `session=${tokens[profile]![a]}${COOKIE_ATTRS}`.length;
    return size <= COOKIE_LIMIT ? `fits (${size})` : `**too big** (${size})`;
  });
  out.push(`| ${profile} | ${cells.join(' | ')} |`);
}

const results: unknown[] = [];
for (const carrier of CARRIERS) {
  out.push('');
  out.push(`## HTTP status when sent as: ${carrier.describe}`);
  out.push('');
  out.push(`| server | payload profile | ${ALGS.join(' | ')} |`);
  out.push(`|---|---|${ALGS.map(() => '---').join('|')}|`);
  for (const [name, url] of Object.entries(targets)) {
    for (const profile of Object.keys(PROFILES)) {
      const cells: string[] = [];
      for (const a of ALGS) {
        const status = await probe(url, carrier.headers(tokens[profile]![a]));
        results.push({ carrier: carrier.id, server: name, profile, alg: a, tokenBytes: tokens[profile]![a].length, status });
        cells.push(status.startsWith('2') || status.startsWith('3') ? status : `**${status}**`);
      }
      out.push(`| ${name} | ${profile} | ${cells.join(' | ')} |`);
    }
  }
}
local.close();

console.log(out.join('\n'));

// The proxies are only measured when PQR_TARGETS names them. A run without them must not
// replace a saved result that has them, or the proxy rows silently disappear.
const saved = 'results/token-size.json';
const before: { server: string }[] = existsSync(saved) ? JSON.parse(readFileSync(saved, 'utf8')) : [];
const missing = [...new Set(before.map((r) => r.server))].filter((s) => !(s in targets));
if (missing.length > 0) {
  console.error(`\nNot saved: results/token-size.* holds servers this run did not measure (${missing.join(', ')}).`);
  console.error('Set PQR_TARGETS to measure them again, or delete the saved files to replace them.');
} else {
  mkdirSync('results', { recursive: true });
  writeFileSync(saved, JSON.stringify(results, null, 2));
  writeFileSync('results/token-size.md', out.join('\n') + '\n');
}
