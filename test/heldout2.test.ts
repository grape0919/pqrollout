// Patterns the detector got wrong on four repositories it had never seen
// (results/heldout-2.md), reduced to a few lines each.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { analyzeFile } from '../src/detect/analyze.ts';
import { isTestFile } from '../src/detect/project.ts';

const sitesOf = (text: string) => analyzeFile('src/x.ts', text).sites.map((s) => [s.api, s.role, s.algorithms.kind === 'literal' ? s.algorithms.values.join('+') : s.algorithms.kind]);

test('payload: jose imported by subpath (jose/jwt/sign, jose/jwt/verify)', () => {
  const a = analyzeFile(
    'src/auth/jwt.ts',
    `import { SignJWT } from 'jose/jwt/sign'
import { jwtVerify } from 'jose/jwt/verify'
export const sign = (secret: string) => new SignJWT({}).setProtectedHeader({ alg: 'HS256', typ: 'JWT' }).sign(new TextEncoder().encode(secret))
export const verify = (token: string, secret: string) => jwtVerify(token, new TextEncoder().encode(secret))
`,
  );
  assert.deepEqual([...a.libraries], ['jose']);
  assert.deepEqual(a.sites.map((s) => [s.api, s.role]), [['jose SignJWT.setProtectedHeader', 'sign'], ['jose.jwtVerify', 'verify']]);
  assert.equal(a.sites[1]!.key, 'secret');
});

test('a subpath of a scoped library is that library; a longer name is not', () => {
  assert.deepEqual([...analyzeFile('a.ts', "import { JwtService } from '@nestjs/jwt/dist/jwt.service';\n").libraries], ['@nestjs/jwt']);
  assert.deepEqual([...analyzeFile('a.ts', "import x from 'jose-browser-runtime';\nimport y from 'josephine/jwt';\n").libraries], []);
});

test('n8n: jose taken from a dynamic import', () => {
  const sites = sitesOf(`export async function check(token: string, jwks: any, issuer: string) {
  const { createLocalJWKSet, jwtVerify } = await import('jose');
  return await jwtVerify(token, createLocalJWKSet(jwks), { issuer });
}
`);
  assert.deepEqual(sites, [['jose.jwtVerify', 'verify', 'absent']]);
});

test('a dynamic import bound to a name, and one that is renamed while destructuring', () => {
  assert.deepEqual(
    sitesOf(`export async function f(t: string, k: CryptoKey) {
  const { jwtVerify: verifyJwt } = await import('jose');
  return verifyJwt(t, k, { algorithms: ['RS256'] });
}
`),
    [['jose.jwtVerify', 'verify', 'RS256']],
  );
  assert.deepEqual(
    sitesOf(`export async function f(t: string, k: string) {
  const jwt = await import('jsonwebtoken');
  return jwt.verify(t, k, { algorithms: ['RS256'] });
}
`).map((s) => s[2]),
    ['RS256'],
  );
});

test('n8n: helpers for end-to-end tests are test code', () => {
  for (const p of [
    'packages/quality/testing/playwright/helpers/jwt-helper.ts',
    'packages/testing/src/token.ts',
    'apps/web/playwright/auth.ts',
    'cypress/support/jwt.ts',
  ]) {
    assert.equal(isTestFile(p), true, p);
  }
  for (const p of ['src/auth/jwt.ts', 'packages/attestation/src/verify.ts', 'src/contesting/jwt.ts', 'src/playwrights/a.ts']) {
    assert.equal(isTestFile(p), false, p);
  }
});

// ---- backstage: an example Dockerfile is not what runs the service ----
const VERIFY = `import { jwtVerify, createRemoteJWKSet } from 'jose';
const jwks = createRemoteJWKSet(new URL('https://issuer.example/jwks'));
export const check = (t: string) => jwtVerify(t, jwks, { algorithms: ['RS256', 'ML-DSA-65'] });
`;
function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-heldout2-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
const check = (root: string) => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--json', '--stage', 'accept-new'], { encoding: 'utf8' });
  const out = JSON.parse(r.stdout) as { summary: { verdict: string }; findings: { rule: string; level: string; where: string }[] };
  return { code: r.status, verdict: out.summary.verdict, runtime: out.findings.filter((f) => /^runtime-(lacks|old)/.test(f.rule)).map((f) => [f.rule, f.level]) };
};
const SERVICE = {
  'package.json': { name: 'mono', private: true },
  'packages/backend/package.json': { name: 'backend', dependencies: { jose: '^6.2.0' } },
  'packages/backend/src/verify.ts': VERIFY,
};

test('old Node.js in contributed, example, docs, CI or test images does not block the service', () => {
  for (const dir of ['contrib/docker/devops', 'examples/minimal', 'docs', '.github/scanner', 'e2e', '.devcontainer']) {
    const r = check(repo({ ...SERVICE, '.nvmrc': '26.15.0\n', [`${dir}/Dockerfile`]: 'FROM node:16-alpine\nCMD ["node", "server.js"]\n' }));
    assert.deepEqual(r.runtime, [['runtime-old-elsewhere', 'info']], dir);
    assert.equal(r.code, 0, dir);
    assert.doesNotMatch(r.verdict, /^Not ready/, dir);
  }
});

test('a deployment directory still counts: docker/, deploy/, the root', () => {
  for (const dir of ['docker', 'deploy/prod', '.']) {
    const r = check(repo({ ...SERVICE, [`${dir}/Dockerfile`]: 'FROM node:20-alpine\nCMD ["node", "server.js"]\n' }));
    assert.deepEqual(r.runtime, [['runtime-lacks-ml-dsa', 'blocker']], dir);
    assert.equal(r.code, 1, dir);
  }
});

test('an example that is itself the package being judged keeps its own pin', () => {
  const r = check(
    repo({
      'package.json': { name: 'mono', private: true },
      'examples/api/package.json': { name: 'example-api', dependencies: { jose: '^6.2.0' } },
      'examples/api/src/verify.ts': VERIFY,
      'examples/api/Dockerfile': 'FROM node:20-alpine\nCMD ["node", "server.js"]\n',
    }),
  );
  assert.deepEqual(r.runtime, [['runtime-lacks-ml-dsa', 'blocker']]);
  assert.equal(r.code, 1);
});

// ---- readings that were not wrong but could be better ----
const keysOf = (text: string) => analyzeFile('src/x.ts', text).sites.map((s) => [s.api, s.key]);

test('backstage: a key held in a class field is read from what the file stores there', () => {
  assert.deepEqual(
    keysOf(`import { createRemoteJWKSet, jwtVerify } from 'jose';
export class Client {
  private keyStore?: unknown;
  async refresh(endpoint: URL) { this.keyStore = createRemoteJWKSet(endpoint); }
  async check(token: string) { return jwtVerify(token, this.keyStore as any, { audience: 'a' }); }
}
`),
    [['jose.jwtVerify', 'jwks']],
  );
});

test('backstage: a field typed as a JWKS getter, assigned from a parameter', () => {
  assert.deepEqual(
    keysOf(`import { createRemoteJWKSet, jwtVerify } from 'jose';
export class Helper {
  private readonly keySet: ReturnType<typeof createRemoteJWKSet>;
  constructor(keySet: ReturnType<typeof createRemoteJWKSet>) { this.keySet = keySet; }
  check(jwt: string) { return jwtVerify(jwt, this.keySet, { issuer: 'https://team.example' }); }
}
`),
    [['jose.jwtVerify', 'jwks']],
  );
});

test('backstage: a shared secret built in one function and used through a context object', () => {
  assert.deepEqual(
    keysOf(`import { jwtVerify } from 'jose';
export const handler = {
  initialize(secret: string) { return { key: Buffer.from(secret, 'base64'), subject: 's' }; },
  async verifyToken(token: string, context: { key: Uint8Array }) { await jwtVerify(token, context.key); },
};
`),
    [['jose.jwtVerify', 'secret']],
  );
});

test('a member name stored as two different kinds of key stays unknown', () => {
  assert.deepEqual(
    keysOf(`import { jwtVerify, createRemoteJWKSet } from 'jose';
export const a = { key: Buffer.from('x', 'base64') };
export const b = { key: createRemoteJWKSet(new URL('https://i.example/jwks')) };
export const check = (t: string, ctx: { key: any }) => jwtVerify(t, ctx.key);
`),
    [['jose.jwtVerify', 'unknown']],
  );
});

test('payload: the key of a jose signer is the argument of .sign() on the same chain', () => {
  assert.deepEqual(
    keysOf(`import { SignJWT } from 'jose';
export const a = (secret: string) => new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).setIssuedAt().sign(new TextEncoder().encode(secret));
export const b = (o: { certificate: { privateKey: CryptoKey } }) => new SignJWT({}).setProtectedHeader({ alg: 'PS256' }).setIssuer('x').sign(o.certificate.privateKey);
export const c = (k: CryptoKey) => new SignJWT({}).setProtectedHeader({ alg: 'ES256' });
`),
    [['jose SignJWT.setProtectedHeader', 'secret'], ['jose SignJWT.setProtectedHeader', 'public-key'], ['jose SignJWT.setProtectedHeader', 'unknown']],
  );
});

test('backstage: GeneralSign and CompactSign are reported under their own names', () => {
  assert.deepEqual(
    keysOf(`import { GeneralSign, CompactSign } from 'jose';
export const a = (p: Uint8Array, o: { privateKey: CryptoKey }, header: any) => new GeneralSign(p).addSignature(o.privateKey).setProtectedHeader(header).done().sign();
export const b = (p: Uint8Array, privateKey: CryptoKey) => new CompactSign(p).setProtectedHeader({ alg: 'ES256' }).sign(privateKey);
`),
    [['jose GeneralSign.setProtectedHeader', 'public-key'], ['jose CompactSign.setProtectedHeader', 'public-key']],
  );
});

test('an encrypted token (JWE) is not a signature site', () => {
  const a = analyzeFile(
    'src/x.ts',
    `import { EncryptJWT, CompactEncrypt, SignJWT } from 'jose';
export const a = (k: Uint8Array) => new EncryptJWT({}).setProtectedHeader({ alg: 'dir', enc: 'A256GCM' }).encrypt(k);
export const b = (p: Uint8Array, k: CryptoKey) => new CompactEncrypt(p).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(k);
export const c = (k: CryptoKey) => new SignJWT({}).setProtectedHeader({ alg: 'ES256' }).sign(k);
`,
  );
  assert.deepEqual(a.sites.map((s) => s.api), ['jose SignJWT.setProtectedHeader']);
});

// ---- where an unreadable algorithm comes from ----
const sourcesOf = (text: string) => analyzeFile('src/x.ts', text).sites.map((s) => (s.algorithms.kind === 'unresolved' ? (s.algorithms.source ?? 'none') : s.algorithms.kind));

test('backstage: a signer that takes alg from its key', () => {
  assert.deepEqual(
    sourcesOf(`import { SignJWT } from 'jose';
export class H {
  private readonly algorithm = 'ES256';
  async issue(key: { alg?: string; kid: string }, k: CryptoKey) {
    return new SignJWT({}).setProtectedHeader({ alg: key.alg ?? this.algorithm, kid: key.kid }).sign(k);
  }
}
export const f = (jwk: { alg: string }, k: CryptoKey) => new SignJWT({}).setProtectedHeader({ alg: jwk.alg }).sign(k);
`),
    ['key', 'key'],
  );
});

test('algorithms passed in by the caller: a parameter, its property, a spread, a destructured local', () => {
  assert.deepEqual(
    sourcesOf(`import jwt from 'jsonwebtoken';
export const a = (t: string, k: string, context: { algorithms: jwt.Algorithm[] }) => jwt.verify(t, k, { algorithms: context.algorithms });
export const b = (t: string, k: string, options: jwt.VerifyOptions) => jwt.verify(t, k, options);
export const c = (t: string, k: string, options: jwt.VerifyOptions) => jwt.verify(t, k, { ...options, audience: 'x' });
export function d(t: string, k: string, credentials: { algorithm: jwt.Algorithm }) {
  const { algorithm } = credentials;
  return jwt.verify(t, k, { algorithms: [algorithm] });
}
`),
    ['caller', 'caller', 'caller', 'caller'],
  );
});

test('algorithms held in a field, and set from configuration', () => {
  assert.deepEqual(
    sourcesOf(`import { jwtVerify } from 'jose';
export class C {
  constructor(private readonly algorithms?: string[]) {}
  check(t: string, k: CryptoKey) { return jwtVerify(t, k, { algorithms: this.algorithms }); }
}
export const e = (t: string, k: CryptoKey) => jwtVerify(t, k, { algorithms: process.env.JWT_ALGS!.split(',') });
`),
    ['field', 'configuration'],
  );
});

test('a value that comes back from a call has no stated source; a literal has none to state', () => {
  assert.deepEqual(
    sourcesOf(`import jwt from 'jsonwebtoken';
export async function a(t: string, r: { resolve(t: string): Promise<{ key: string; algorithm: jwt.Algorithm }> }) {
  const { key, algorithm } = await lookup(t);
  return jwt.verify(t, key, { algorithms: [algorithm] });
}
declare function lookup(t: string): Promise<{ key: string; algorithm: jwt.Algorithm }>;
export const b = (t: string, k: string) => jwt.verify(t, k, { algorithms: ['RS256'] });
`),
    ['none', 'literal'],
  );
});

test('the gate says what to look at for each source', () => {
  const root = repo({
    'package.json': { name: 'svc', dependencies: { jose: '^6.2.0' } },
    '.nvmrc': '26.15.0\n',
    'src/a.ts': `import { SignJWT, jwtVerify, createRemoteJWKSet } from 'jose';
const jwks = createRemoteJWKSet(new URL('https://issuer.example/jwks'));
export const sign = (key: { alg: string }, k: CryptoKey) => new SignJWT({}).setProtectedHeader({ alg: key.alg }).sign(k);
export const verify = (t: string, options: { algorithms: string[] }) => jwtVerify(t, jwks, options);
`,
  });
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--json', '--stage', 'accept-new'], { encoding: 'utf8' });
  const out = JSON.parse(r.stdout) as { gate: { unverified: { reason: string }[] }; findings: { rule: string; message: string }[] };
  assert.deepEqual(out.gate.unverified.map((u) => u.reason.replace(/^[^:]+: /, '').split(/[;,]/)[0]), [
    'the algorithm is the one of the key it is given',
    'algorithms are passed in by the caller',
  ]);
  const msgs = out.findings.filter((f) => f.rule === 'algorithms-not-readable').map((f) => f.message);
  assert.match(msgs[0]!, /The algorithm is the one of the key it is given/);
  assert.match(msgs[1]!, /Algorithms are passed in by the caller; check where this verifier is called from\. If you know the value in use, declare it under "sites" in pq-migration\.json\.$/);
});
