// Patterns the detector got wrong on a sixth set of repositories it had never seen
// (results/heldout-6.md), reduced to a few lines each. Two of them let the stage gate pass a
// project whose own verifier rejects ML-DSA.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { analyzeFile } from '../src/detect/analyze.ts';
import { externalIssuerOf } from '../src/detect/issuers.ts';

const sitesOf = (text: string, file = 'src/x.ts') =>
  analyzeFile(file, text).sites.map((s) => [s.line, s.api, s.role, s.key, s.algorithms.kind === 'literal' ? s.algorithms.values.join('+') : s.algorithms.kind]);

function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-heldout6-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
type Out = {
  summary: { verdict: string; byClass: Record<string, number> };
  findings: { rule: string; level: string; where: string; message: string }[];
  sites: { file: string; line: number; api: string; key: string; algorithms: { kind: string; values?: string[] } }[];
  gate?: { passed: boolean; applicable: boolean; violations: { rule: string; where: string }[]; external: { where: string; issuer: string }[] };
};
const check = (root: string, ...args: string[]) =>
  JSON.parse(spawnSync(process.execPath, ['src/detect/cli.ts', root, '--json', ...args], { encoding: 'utf8' }).stdout) as Out;

// ---- Wiki.js: its own RS256 tokens, signed and checked with node:crypto ----
const WIKI = `import crypto from 'node:crypto'
const encodeSegment = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url')
export function signJwt(claims: object, privateKey: crypto.KeyObject) {
  const payload = \`\${encodeSegment({ alg: 'RS256', typ: 'JWT' })}.\${encodeSegment(claims)}\`
  return \`\${payload}.\${crypto.sign('RSA-SHA256', Buffer.from(payload), privateKey).toString('base64url')}\`
}
export function verifyJwt(token: string, publicKey: crypto.KeyObject) {
  const [h, c, s] = token.split('.')
  const header = JSON.parse(Buffer.from(h, 'base64url').toString())
  if (header?.alg !== 'RS256') throw new Error('Token algorithm is not supported.')
  return crypto.verify('RSA-SHA256', Buffer.from(\`\${h}.\${c}\`), publicKey, Buffer.from(s, 'base64url'))
}
`;

test('wiki: a JWS signed and checked by hand with node:crypto is read', () => {
  assert.deepEqual(sitesOf(WIKI), [
    [4, 'node:crypto (hand-written JWS)', 'sign', 'public-key', 'RS256'],
    [10, 'node:crypto (hand-written JWS)', 'verify', 'public-key', 'RS256'],
  ]);
});

test('wiki: the gate fails where it passed before, and the verdict says not ready', () => {
  const out = check(repo({ 'package.json': { name: 'wiki', engines: { node: '>=24.7' } }, '.nvmrc': '24.11', 'backend/helpers/jwt.ts': WIKI }), '--stage', 'accept-new');
  assert.equal(out.gate?.passed, false);
  assert.deepEqual(out.gate?.violations.map((v) => [v.rule, v.where]), [['verifier-does-not-accept-target', 'backend/helpers/jwt.ts:10']]);
  assert.match(out.summary.verdict, /^Not ready to accept ML-DSA tokens: a verifier of the project's own lists only classical algorithms \(backend\/helpers\/jwt\.ts:10\)\. No library or runtime is in the way; add the target algorithm to its list/);
});

test('LibreChat: createSign and an alg from a variable; an allowlist given with includes()', () => {
  assert.deepEqual(
    sitesOf(`import { createSign } from 'crypto';
      export function appJwt(key: string) {
        const header = { alg: 'RS256', typ: 'JWT' };
        const signer = createSign('RSA-SHA256');
        return signer.sign(key, 'base64url');
      }
      export function codeApi(config: { alg: string }, key: string) {
        const header = { alg: config.alg, typ: 'JWT', kid: 'k1' };
        return createSign('sha256').sign(key);
      }`),
    [
      [3, 'node:crypto (hand-written JWS)', 'sign', 'public-key', 'RS256'],
      [8, 'node:crypto (hand-written JWS)', 'sign', 'unknown', 'unresolved'],
    ],
  );
  assert.deepEqual(
    sitesOf(`import * as crypto from 'node:crypto';
      const ALLOWED = ['ES256', 'ES384'];
      export function check(h: { alg: string }, data: Buffer, key: crypto.KeyObject, sig: Buffer) {
        if (!ALLOWED.includes(h.alg)) throw new Error('alg');
        return crypto.verify('sha256', data, key, sig);
      }`),
    [[4, 'node:crypto (hand-written JWS)', 'verify', 'public-key', 'ES256+ES384']],
  );
});

test('medplum CLI: a header signed with createHmac is HMAC', () => {
  assert.deepEqual(
    sitesOf(`import { createHmac } from 'node:crypto';
      export function jwtBearer(secret: string, claims: object) {
        const header = { typ: 'JWT', alg: 'HS256' };
        return createHmac('sha256', secret).update(JSON.stringify([header, claims])).digest('base64url');
      }`),
    [[3, 'node:crypto (hand-written JWS)', 'sign', 'secret', 'HS256']],
  );
});

test('not a hand-written JWS: JWE and WebAuthn headers, a library signer, crypto without a header', () => {
  assert.deepEqual(sitesOf(`import crypto from 'crypto';
    export const jwe = { alg: 'dir', enc: 'A256GCM' };
    export const webauthn = { alg: -7, type: 'public-key' };
    export const s = (k: crypto.KeyObject, d: Buffer) => crypto.sign('sha256', d, k);`), []);
  // jose's own header object is its site, not a second one.
  const jose = sitesOf(`import { SignJWT } from 'jose';
    import crypto from 'node:crypto';
    export const t = (k: CryptoKey) => new SignJWT({}).setProtectedHeader({ alg: 'ES256', typ: 'JWT' }).sign(k);
    export const d = (x: Buffer) => crypto.createHash('sha256').update(x).digest();`);
  assert.deepEqual(jose.map((s) => s[1]), ['jose SignJWT.setProtectedHeader']);
  // A header-looking object in a file that signs nothing.
  assert.deepEqual(sitesOf(`export const header = { alg: 'RS256', typ: 'JWT' };`), []);
});

// ---- medplum: algorithm names kept in a constant object in another package ----
test('medplum: members of a constant object or a string enum from another file are read', () => {
  const out = check(
    repo({
      'package.json': { name: 'medplum', workspaces: ['packages/*'] },
      'packages/core/package.json': { name: '@medplum/core' },
      'packages/core/src/client.ts': `export const OAuthSigningAlgorithm = {\n  ES256: 'ES256',\n  ES384: 'ES384',\n  RS256: 'RS256',\n} as const;\nexport enum KeyAlg { Edwards = 'EdDSA', Rsa = "RS256" }\n`,
      'packages/server/package.json': { name: '@medplum/server', dependencies: { jose: '^6.2.0' } },
      'packages/server/src/keys.ts': `import { jwtVerify, CompactSign } from 'jose';
import { OAuthSigningAlgorithm, KeyAlg } from '@medplum/core';
const SHC_SIGNING_ALG = OAuthSigningAlgorithm.ES384;
export const verifyJwt = (t: string, getKey: any) =>
  jwtVerify(t, getKey, { issuer: 'https://medplum.example', algorithms: [OAuthSigningAlgorithm.ES256, OAuthSigningAlgorithm.ES384, OAuthSigningAlgorithm.RS256] });
export const shc = (k: CryptoKey) => new CompactSign(new Uint8Array()).setProtectedHeader({ alg: SHC_SIGNING_ALG }).sign(k);
export const ed = (t: string, k: CryptoKey) => jwtVerify(t, k, { algorithms: [KeyAlg.Edwards] });
`,
    }),
    '--stage',
    'accept-new',
  );
  assert.deepEqual(out.sites.map((s) => [s.line, s.algorithms.values?.join('+') ?? s.algorithms.kind]), [
    [5, 'ES256+ES384+RS256'],
    [6, 'ES384'],
    [7, 'EdDSA'],
  ]);
  assert.equal(out.gate?.passed, false);
  assert.ok(out.gate?.violations.some((v) => v.rule === 'verifier-does-not-accept-target' && v.where === 'packages/server/src/keys.ts:5'));
});

// ---- LibreChat: a key provider that hands back the shared secret ----
test('LibreChat: passport-jwt with a secretOrKeyProvider returning JWT_SECRET is HMAC', () => {
  const [hmac, jwks] = [
    `import { Strategy, ExtractJwt } from 'passport-jwt';
     export const s = new Strategy({ jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
       secretOrKeyProvider: (req, _t, done) => done(null, pick(req, process.env.JWT_SECRET)) }, verify);`,
    `import { Strategy, ExtractJwt } from 'passport-jwt';
     import { passportJwtSecret } from 'jwks-rsa';
     export const s = new Strategy({ jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
       secretOrKeyProvider: passportJwtSecret({ jwksUri: 'https://idp.example/jwks' }) }, verify);`,
  ].map((t) => sitesOf(t)[0]!);
  assert.deepEqual([hmac[3], jwks[3]], ['secret', 'jwks']);
});

// ---- redwood: Auth0 named only by its environment variable; the Clerk Node SDK ----
test('redwood: an Auth0 verifier whose domain comes from AUTH0_DOMAIN is external', () => {
  const site = { file: 'auth0/decoder.ts', line: 1, library: 'jsonwebtoken', role: 'verify' as const, api: 'jsonwebtoken.verify', algorithms: { kind: 'literal' as const, values: ['RS256'] }, key: 'jwks' as const, issuer: '`https://${process.env.AUTH0_DOMAIN}/.well-known/jwks.json`' };
  assert.equal(externalIssuerOf(site)?.name, 'Auth0');
});

test('redwood: @clerk/clerk-sdk-node loaded with import() is a library whose calls are not read', () => {
  const out = check(
    repo({
      'package.json': { name: 'clerk-provider', dependencies: { '@clerk/clerk-sdk-node': '^4.13.0' } },
      'src/decoder.ts': "export const decode = async (t: string) => {\n  const { verifyToken } = await import('@clerk/clerk-sdk-node');\n  return verifyToken(t, {});\n};\n",
    }),
  );
  assert.ok(out.findings.some((f) => f.rule === 'library-calls-not-read' && /@clerk\/clerk-sdk-node verifies Clerk session tokens/.test(f.message)));
});
