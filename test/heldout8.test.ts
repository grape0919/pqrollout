// Patterns the detector got wrong on an eighth set of repositories it had never seen
// (results/heldout-8.md), reduced to a few lines each, and cases built to make the gate pass
// a project that is not ready.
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
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-heldout8-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
const gate = (src: string) => spawnSync(process.execPath, ['src/detect/cli.ts', repo({ 'package.json': { name: 'x' }, '.nvmrc': '24.11', 'src/token.ts': src }), '--stage', 'accept-new'], { encoding: 'utf8' });

// ---- nango: the header's alg is read by a helper ----
const LEGACY = (alg: string, verify: string) => `import { createHmac, sign, timingSafeEqual, verify } from 'node:crypto';
import { jwtHeaderAlg } from './token.js';
export function check(token: string, key: string) {
  const [h, p, s] = token.split('.');
  if (jwtHeaderAlg(token) !== '${alg}') return false;
  return ${verify};
}
`;
test('nango: `jwtHeaderAlg(token) !== "EdDSA"` is the check of a hand-written verifier', () => {
  assert.deepEqual(sitesOf(LEGACY('EdDSA', "verify(null, Buffer.from(h + '.' + p), key, Buffer.from(s!, 'base64url'))")), [[5, HAND, 'verify', 'public-key', 'EdDSA']]);
  assert.deepEqual(sitesOf(LEGACY('HS256', "timingSafeEqual(Buffer.from(s!), Buffer.from(createHmac('sha256', key).update(h + '.' + p).digest('base64url')))")), [[5, HAND, 'verify', 'secret', 'HS256']]);
});

// ---- nango: Google's Pub/Sub token, checked without a look at `alg` ----
const NO_ALG = (digest: string) => `import crypto from 'node:crypto';
export async function validate(token: string, jwks: any[]) {
  const [h, p, s] = token.split('.');
  const header = JSON.parse(Buffer.from(h!, 'base64url').toString());
  const key = crypto.createPublicKey({ key: jwks.find((k) => k.kid === header.kid), format: 'jwk' });
  return crypto.verify(${digest}, Buffer.from(h + '.' + p), key, Buffer.from(s!, 'base64url'));
}
`;
test('nango: a verifier that never looks at `alg` is still a verifier', () => {
  assert.deepEqual(sitesOf(NO_ALG("'RSA-SHA256'")), [[6, HAND, 'verify', 'public-key', 'RS256']]);
  // The digest alone does not tell ECDSA from RSA, and null leaves it to the key.
  assert.deepEqual(sitesOf(NO_ALG("'sha256'")), [[6, HAND, 'verify', 'unknown', 'unresolved']]);
  assert.deepEqual(sitesOf(NO_ALG('null')), [[6, HAND, 'verify', 'unknown', 'unresolved']]);
});

test('a dotted value that is not a token is not a hand-written verifier', () => {
  const src = "import { verify } from 'node:crypto';\nexport const v = (x: string, k: string) => { const [a, b] = x.split('.'); return verify('sha256', Buffer.from(a!), k, Buffer.from(b!)); };\n";
  assert.deepEqual(sitesOf(src), []);
});

// ---- nango: the signature comes from a KMS ----
test('nango: a header written out for a signature made elsewhere is a signer', () => {
  const signer = (call: string) => sitesOf(`const ALGORITHM = 'ES256';
export async function issue(claims: object, kid: string, kms: any, sign: (d: Buffer) => Promise<Buffer>) {
  const input = b64(JSON.stringify({ alg: ALGORITHM, kid })) + '.' + b64(JSON.stringify(claims));
  return input + '.' + b64(await ${call});
}
`);
  const expected = [[3, HAND, 'sign', 'public-key', 'ES256']];
  assert.deepEqual(signer('sign(Buffer.from(input))'), expected);
  assert.deepEqual(signer('kms.asymmetricSign({ data: input })'), expected);
  assert.deepEqual(signer("kms.send(new SignCommand({ Message: Buffer.from(input) }))"), expected);
  // Nothing signs here: the object is only logged.
  assert.deepEqual(signer('Object.assign(input)'), []);
});

test('Ghost: the header a verifier expects, written out for an error text, is not a signer', () => {
  const src = `import { CompactSign } from 'jose';
const EXPECTED = JSON.stringify({ alg: 'Ed25519' });
export const answer = (body: Uint8Array, privateKey: any) => new CompactSign(body).setProtectedHeader({ alg: 'Ed25519' }).sign(privateKey);
export const refuse = () => ({ error: 'Expected a protected header of ' + EXPECTED });
`;
  assert.deepEqual(sitesOf(src).map((s) => s[0]), [3]);
});

test('nango: the header given to a library call is not a second signer', () => {
  const src = `import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
export const id = (x: string, k: string) => crypto.sign('sha256', Buffer.from(x), k);
export const t = (privateKey: string) => jwt.sign({}, privateKey, { algorithm: 'PS256', header: { alg: 'PS256', typ: 'JWT' } });
`;
  assert.deepEqual(sitesOf(src), [[4, 'jsonwebtoken.sign', 'sign', 'public-key', 'PS256']]);
});

// ---- InsForge: a look at the header before the library verifies ----
const PEEK = (peek: string, algorithms: string) => `import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
export const same = (a: Buffer, b: Buffer) => crypto.timingSafeEqual(a, b);
export function v(token: string, publicKey: string) {
  const { header } = jwt.decode(token, { complete: true })!;
  if (header.alg === '${peek}')
    return jwt.verify(token, publicKey, { algorithms: ['${algorithms}'] });
}
`;
test('InsForge: a check of `alg` in front of the library call that lists it is not a second verifier', () => {
  assert.deepEqual(sitesOf(PEEK('RS256', 'RS256')), [[7, 'jsonwebtoken.verify', 'verify', 'public-key', 'RS256']]);
  assert.equal(sitesOf(PEEK('ES256', 'RS256')).length, 2, 'an algorithm the library call does not list stays');
});

// ---- emdash: the `alg` member of a key, not of a header ----
test('emdash: checking the members of a JWK is not verifying a token', () => {
  const src = `export async function load(entry: any) {
  if (entry['kty'] !== 'EC' || entry['crv'] !== 'P-256' || entry['alg'] !== 'ES256') return null;
  const key = await crypto.subtle.importKey('jwk', entry, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const probe = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new Uint8Array(1));
  return (await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, probe, new Uint8Array(1))) ? key : null;
}
`;
  assert.deepEqual(sitesOf(src), []);
});

// ---- audiobookshelf: jsonwebtoken copied into the project; Termix: import() and .default ----
test('audiobookshelf: a copy of the library in ../libs is the library', () => {
  const src = (path: string) => sitesOf(`const jwt = require('${path}');\nexports.v = (t, secret) => jwt.verify(t, secret);\n`);
  assert.deepEqual(src('../libs/jsonwebtoken'), [[2, 'jsonwebtoken.verify', 'verify', 'secret', 'absent']]);
  assert.deepEqual(src('../../vendor/jsonwebtoken/index.js'), [[2, 'jsonwebtoken.verify', 'verify', 'secret', 'absent']]);
  assert.deepEqual(src('../utils/jsonwebtoken'), [], "the project's own wrapper has a signature of its own");
});

test('Termix: `const jwt = await import("jsonwebtoken")` is called through .default', () => {
  assert.deepEqual(sitesOf("export async function t(secret: string) {\n  const jwt = await import('jsonwebtoken');\n  return jwt.default.verify(jwt.default.sign({}, secret), secret);\n}\n").map((s) => s.slice(1, 4)), [
    ['jsonwebtoken.verify', 'verify', 'secret'],
    ['jsonwebtoken.sign', 'sign', 'secret'],
  ]);
});

// ---- Termix: createHmac under a header whose name is a parameter ----
const FORGE = (extra: string) => `import crypto from 'node:crypto';
export async function forge(payload: string, key: string, alg: string, kms: any) {
  const head = Buffer.from(JSON.stringify({ alg, typ: 'JWT' })).toString('base64url');
  const mac = crypto.createHmac('sha256', key).update(head + '.' + payload).digest('base64url');
  return ${extra};
}
`;
test('Termix: createHmac("sha256") makes HS256, unless something else in the file can sign', () => {
  assert.deepEqual(sitesOf(FORGE('mac')), [[3, HAND, 'sign', 'secret', 'HS256']]);
  assert.equal(sitesOf(FORGE('await kms.asymmetricSign(head)'))[0]![4], 'unresolved');
  assert.equal(sitesOf(FORGE("crypto.sign('sha256', Buffer.from(head), key)"))[0]![4], 'unresolved');
});

// ---- TREK: the allowlist is a condition above the call ----
const GUARD = (guard: string, after = '') => sitesOf(`import jwt from 'jsonwebtoken';
export function v(token: string, publicKey: string, alg: string) {
  ${guard}
  ${after}
  return jwt.verify(token, publicKey, { algorithms: [alg as jwt.Algorithm] });
}
`)[0]![4];
test('TREK: a condition that ends the function limits what the algorithm can be', () => {
  assert.equal(GUARD('if (!alg || !/^(RS256|ES256)$/.test(alg)) return null;'), 'RS256+ES256');
  assert.equal(GUARD("if (!['RS256', 'ML-DSA-65'].includes(alg)) { throw new Error(alg); }"), 'RS256+ML-DSA-65');
});
test('a condition that does not limit the algorithm is not taken for one that does', () => {
  assert.equal(GUARD('if (/^(RS256|ES256)$/.test(alg)) return null;'), 'unresolved', 'refuses these');
  assert.equal(GUARD('if (!/^(RS256|ES256)$/.test(alg)) log(alg);'), 'unresolved', 'goes on');
  assert.equal(GUARD('if (!/^(RS256|ES256)$/.test(alg) && strict) return null;'), 'unresolved', 'only when strict');
  assert.equal(GUARD('if (!/^(RS256|ES256)/.test(alg)) return null;'), 'unresolved', 'not anchored');
  assert.equal(GUARD('if (!/^(RS|ES)256$/.test(alg)) return null;'), 'unresolved', 'not a list of names');
  assert.equal(GUARD('if (strict) { if (!/^(RS256|ES256)$/.test(alg)) return null; }'), 'unresolved', 'in another block');
  assert.equal(GUARD('', 'if (!/^(RS256|ES256)$/.test(token)) return null;'), 'unresolved', 'of something else');
  assert.equal(GUARD('if (!/^(ML-DSA-65)$/.test(alg)) return null;', "alg = 'RS256';"), 'unresolved', 'assigned after the check');
});

// ---- the gate must not pass these ----
test('the gate fails on classical tokens made or checked by hand, however they are written', () => {
  const kms = "export const t = async (kms: any, x: string) => {\n  const input = b64(JSON.stringify({ alg: 'RS256', typ: 'JWT' })) + '.' + x;\n  return input + '.' + (await kms.asymmetricSign(input));\n};\n";
  const beside = `import { jwtVerify } from 'jose';\nexport const own = (t: string, k: any) => jwtVerify(t, k, { algorithms: ['ML-DSA-65', 'ES256'] });\n${NO_ALG("'RSA-SHA256'")}`;
  for (const [name, src] of Object.entries({ 'no digest': NO_ALG('null'), 'no look at alg': NO_ALG("'RSA-SHA256'"), 'digest only': NO_ALG("'sha256'"), 'beside a library': beside })) {
    const r = gate(src);
    assert.equal(r.status, 1, `${name}\n${r.stdout}`);
    assert.match(r.stdout, /src\/token\.ts:\d+/, name);
  }
  // The first stage is about verifiers; a classical signer is what the next one moves.
  assert.match(gate(kms).stdout, /src\/token\.ts:2/);
});

// ---- emdash: Cloudflare Access signs these tokens ----
test('a verifier of Cloudflare Access tokens waits for Cloudflare', () => {
  const r = gate("import { createRemoteJWKSet, jwtVerify } from 'jose';\nconst keys = createRemoteJWKSet(new URL('https://acme.cloudflareaccess.com/cdn-cgi/access/certs'));\nexport const v = (t: string) => jwtVerify(t, keys, { algorithms: ['RS256'] });\n");
  assert.match(r.stdout, /Cloudflare Access/);
});
