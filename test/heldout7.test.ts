// Patterns the detector got wrong on a seventh set of repositories it had never seen
// (results/heldout-7.md), reduced to a few lines each.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { analyzeFile } from '../src/detect/analyze.ts';

const sitesOf = (text: string) =>
  analyzeFile('src/x.ts', text).sites.map((s) => [s.line, s.api, s.role, s.key, s.algorithms.kind === 'literal' ? s.algorithms.values.join('+') : s.algorithms.kind]);
const HAND = 'node:crypto (hand-written JWS)';

function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-heldout7-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
const check = (root: string, ...args: string[]) => spawnSync(process.execPath, ['src/detect/cli.ts', root, ...args], { encoding: 'utf8' });

// ---- pangolin: a licence token checked by hand, the digest picked in a switch ----
const PANGOLIN = `import * as crypto from "crypto";
function validateJWT(token: string, publicKey: string) {
  const [h, p, signature] = token.split(".");
  const header = JSON.parse(Buffer.from(h, "base64").toString());
  const algorithm = header.alg;
  return verify(h + "." + p, signature, publicKey, algorithm);
}
function verify(input: string, signature: string, publicKey: string, algorithm: string) {
  let digest: string;
  switch (algorithm) {
    case "RS256":
      digest = "RSA-SHA256";
      break;
    case "ES256":
      digest = "SHA256";
      break;
    default:
      throw new Error("Unsupported algorithm");
  }
  return crypto.createVerify(digest).update(input).verify(publicKey, signature, "base64");
}
`;

test('pangolin: a verifier that switches over the algorithm name is read, and the gate fails', () => {
  assert.deepEqual(sitesOf(PANGOLIN), [[10, HAND, 'verify', 'public-key', 'RS256+ES256']]);
  // With its HMAC signer declared this project passed the gate before.
  const root = repo({
    'package.json': { name: 'pangolin', dependencies: { jsonwebtoken: '9.0.3' } },
    '.nvmrc': '24.11',
    'server/licenseJwt.ts': PANGOLIN,
    'server/state.ts': "import jsonwebtoken from 'jsonwebtoken';\nexport const s = (key: string, test: boolean) => jsonwebtoken.sign({}, key, test ? { expiresIn: 60 } : undefined);\n",
    'pq-migration.json': { stage: 'accept-new', allowUnjudged: true },
  });
  const r = check(root);
  assert.equal(r.status, 1, r.stdout);
  assert.match(r.stdout, /\[verifier-does-not-accept-target\] server\/licenseJwt\.ts:10/);
});

test('a table keyed by algorithm names is read like the switch', () => {
  const src = PANGOLIN.replace(/ {2}let digest: string;\n {2}switch[\s\S]*?\n {2}}\n/, '  const digest = ({ RS256: "RSA-SHA256", RS512: "RSA-SHA512" } as Record<string, string>)[algorithm]!;\n');
  assert.deepEqual(sitesOf(src), [[9, HAND, 'verify', 'public-key', 'RS256+RS512']]);
});

test('a hand-written verifier with no readable algorithm check is reported as unreadable and fails the gate', () => {
  const src = PANGOLIN.replace(/ {2}let digest: string;\n {2}switch[\s\S]*?\n {2}}\n/, '  const digest = digestFor(algorithm);\n').replace('import', 'import { digestFor } from "./digests";\nimport');
  assert.deepEqual(sitesOf(src), [[4, HAND, 'verify', 'unknown', 'unresolved']]);
  const r = check(repo({ 'package.json': { name: 'x' }, '.nvmrc': '24.11', 'src/jwt.ts': src }), '--stage', 'accept-new');
  assert.equal(r.status, 1, r.stdout);
  assert.match(r.stdout, /src\/jwt\.ts:4/);
});

test("novu, found by that rule: the header's alg taken out by destructuring or into a constant", () => {
  const src = (take: string) => `export async function ok(token: string, key: CryptoKey) {
  const [h, p, s] = token.split('.');
  const header = JSON.parse(atob(h!));
  ${take}
  if (algorithm !== 'RS256') return false;
  return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, bytes(s), bytes(h + '.' + p));
}
`;
  for (const take of ['const { alg: algorithm } = header;', 'const algorithm = header.alg;']) {
    assert.deepEqual(sitesOf(src(take)), [[5, HAND, 'verify', 'public-key', 'RS256']], take);
  }
});

test('not taken for a JWS verifier: WebAuthn, a webhook signature, a switch in a signer', () => {
  const none = (src: string) => assert.deepEqual(sitesOf(src).filter((s) => s[2] === 'verify'), []);
  none("import { verify } from 'crypto';\nexport const ok = (cose: { alg: number }, d: Buffer, k: string, s: Buffer) => verify(cose.alg === -7 ? 'sha256' : null, d, k, s);\n");
  none("import { createVerify } from 'crypto';\nexport const ok = (h: string, b: string, k: string) => { const [ts, sig] = h.split('.'); return createVerify('sha256').update(ts + b).verify(k, sig!); };\n");
  // The HMAC comparison of a signed cookie: no public key is involved.
  none("import { createHmac, timingSafeEqual } from 'crypto';\nexport const ok = (t: string, k: string, o: { alg: string }) => { const [a, b] = t.split('.'); return timingSafeEqual(createHmac(o.alg, k).update(a!).digest(), Buffer.from(b!)); };\n");
});

// ---- langfuse: the header is checked by a zod schema ----
test('langfuse: a header schema with z.literal is the verifier, not a signer', () => {
  const src = `import { sign, verify } from "node:crypto";
import { z } from "zod";
const HeaderSchema = z.object({
  alg: z.literal("ES256"),
  typ: z.literal("JWT"),
});
export const make = (claims: string, key: string) => {
  const input = JSON.stringify({ alg: "ES256", typ: "JWT" }) + "." + claims;
  return input + "." + sign("sha256", Buffer.from(input), key).toString("base64url");
};
export const read = (token: string, key: string) => {
  const [h, p, s] = token.split(".");
  HeaderSchema.parse(JSON.parse(h!));
  return verify("sha256", Buffer.from(h + "." + p), key, Buffer.from(s!, "base64url"));
};
`;
  assert.deepEqual(sitesOf(src), [
    [8, HAND, 'sign', 'public-key', 'ES256'],
    [4, HAND, 'verify', 'public-key', 'ES256'],
  ]);
  assert.deepEqual(sitesOf(src.replace('z.literal("ES256")', 'z.enum(["ES256", "ML-DSA-65"])'))[1], [4, HAND, 'verify', 'public-key', 'ES256+ML-DSA-65']);
});

// ---- pangolin: options that depend on a condition ----
test('pangolin: options written as a condition are read when both branches agree', () => {
  const sign = (options: string) => sitesOf(`import jwt from 'jsonwebtoken';\nexport const t = (secret: string, x: boolean) => jwt.sign({}, secret, ${options});\n`)[0]!.slice(3);
  assert.deepEqual(sign('x ? { expiresIn: 60 } : undefined'), ['secret', 'absent']);
  assert.deepEqual(sign("x ? { algorithm: 'RS256' } : { algorithm: 'RS256', expiresIn: 60 }"), ['secret', 'RS256']);
  assert.deepEqual(sign("x ? { algorithm: 'RS256' } : undefined"), ['secret', 'unresolved']);
  assert.deepEqual(sign('x ? options : undefined'), ['secret', 'unresolved']);
});

test('the gate does not say that no site was read when it lists sites of another party', () => {
  const r = check(repo({
    'package.json': { name: 'x', dependencies: { jose: '6.3.1' } },
    '.nvmrc': '22',
    'src/google.ts': "import { jwtVerify, createRemoteJWKSet } from 'jose';\nconst keys = createRemoteJWKSet(new URL('https://www.googleapis.com/oauth2/v3/certs'));\nexport const v = (t: string) => jwtVerify(t, keys, { issuer: 'https://accounts.google.com' });\n",
  }), '--stage', 'accept-new');
  assert.equal(r.status, 1, r.stdout);
  assert.match(r.stdout, /No public-key JWT site of the project's own was read; it fails on what its libraries or runtime cannot do\./);
});

test('conditions chained through constants, and a file full of tables, do not hold the tool up', () => {
  const chain = Array.from({ length: 60 }, (_, i) => `const o${i} = x ? o${i + 1} : o${i + 1};\n`).join('');
  const tables = "import { createVerify } from 'crypto';\nexport function v(t: string, k: string) {\n  const [h, , s] = t.split('.');\n  const { alg } = JSON.parse(h!);\n" + "x({ RS256: 'a' });\n".repeat(10_000) + "return createVerify('sha256').verify(k, s!);\n}\n";
  const started = Date.now();
  assert.equal(sitesOf(`import jwt from 'jsonwebtoken';\n${chain}const o60 = {};\njwt.sign({}, secret, o0);\n`)[0]![4], 'unresolved');
  assert.deepEqual(sitesOf(tables), [[5, HAND, 'verify', 'public-key', 'RS256']]);
  assert.ok(Date.now() - started < 5000, `${Date.now() - started} ms`);
});

test('a hand-written verifier is read in a file that never says JWT', () => {
  const src = PANGOLIN.replaceAll('JWT', 'Licence');
  assert.doesNotMatch(src, /jwt|jose|oidc|cookie/i);
  const r = check(repo({ 'package.json': { name: 'x' }, '.nvmrc': '24.11', 'src/licence.ts': src }), '--stage', 'accept-new');
  assert.equal(r.status, 1, r.stdout);
  assert.match(r.stdout, /\[verifier-does-not-accept-target\] src\/licence\.ts:10/);
});
