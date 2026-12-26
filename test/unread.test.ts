// A JWT library function the code refers to without calling it where it can be read
// (passed on, handed out, stored) is reported, because what is signed or verified through
// it is not checked. Each of the three checks on unseen repositories (results/heldout-*.md)
// found a new way of doing this; the report is meant to catch the next one.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { analyzeFile } from '../src/detect/analyze.ts';

const unreadOf = (text: string) => analyzeFile('src/x.ts', text).unread.map((u) => `${u.line} ${u.library} ${u.fn} ${u.how}`);

test('infisical before the wrapper fix: the object that hands out sign and verify', () => {
  assert.deepEqual(
    unreadOf(`import jwtDep from 'jsonwebtoken';
export const factory = () => {
  const jwt = () => ({ sign: jwtDep.sign, verify: jwtDep.verify, decode: jwtDep.decode });
  return { jwt };
};
`),
    ['3 jsonwebtoken sign handed-out', '3 jsonwebtoken verify handed-out'],
  );
});

test('a library function passed to another function, or stored', () => {
  assert.deepEqual(
    unreadOf(`import jwt from 'jsonwebtoken';
import { jwtVerify } from 'jose';
import { wrap } from './util';
export const v = wrap(jwt.verify);
export const keep = { fn: null as unknown };
keep.fn = jwtVerify;
module.exports = { verify: jwt.verify };
`),
    ['4 jsonwebtoken verify passed', '6 jose jwtVerify stored', '7 jsonwebtoken verify handed-out'],
  );
});

test('the module object itself handed to something else', () => {
  assert.deepEqual(
    unreadOf(`import * as jwt from 'jsonwebtoken';
import { TokenService } from './tokens';
export const tokens = new TokenService(jwt);
export default { jwt };
`),
    ['3 jsonwebtoken * passed', '4 jsonwebtoken * handed-out'],
  );
});

test('what is read is not reported: calls, renames that are followed, jose classes with a read chain', () => {
  assert.deepEqual(
    unreadOf(`import jwt, { type VerifyOptions } from 'jsonwebtoken';
import { promisify } from 'node:util';
import { SignJWT, jwtVerify, createRemoteJWKSet, decodeJwt, errors } from 'jose';
const verifyJwt = promisify(jwt.verify);
const bound = jwt.sign.bind(jwt);
export const a = (t: string, k: string) => jwt.verify(t, k, { algorithms: ['RS256'] });
export const b = (t: string, k: string) => verifyJwt(t, k, { algorithms: ['RS256'] } as VerifyOptions);
export const c = (p: object, k: string) => bound(p, k, { algorithm: 'RS256' });
export const d = (k: CryptoKey) => new SignJWT({}).setProtectedHeader({ alg: 'ES256' }).sign(k);
export const e = (t: string) => jwtVerify(t, createRemoteJWKSet(new URL('https://i.example/jwks')), { algorithms: ['ES256'] });
export const f = (t: string) => decodeJwt(t);
export const g = (x: unknown) => x instanceof errors.JWTExpired;
export const h = jwt.decode;
`),
    [],
  );
});

test('types and import lines are not uses', () => {
  assert.deepEqual(
    unreadOf(`import jwt, { sign, verify } from 'jsonwebtoken';
import type { SignJWT } from 'jose';
export type Verifier = typeof jwt.verify;
export type Signer = typeof sign;
export type V2 = Parameters<typeof verify>[1];
export type S = SignJWT;
`),
    [],
  );
});

test('a jose class instantiated without a readable setProtectedHeader chain is reported', () => {
  assert.deepEqual(
    unreadOf(`import { SignJWT } from 'jose';
export const make = (claims: object) => new SignJWT(claims as any);
`),
    ['2 jose SignJWT other'],
  );
});

function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-unread-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
const check = (root: string, ...extra: string[]) => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--json', ...extra], { encoding: 'utf8' });
  return { code: r.status, out: JSON.parse(r.stdout) as { findings: { rule: string; where: string; level: string }[]; gate?: { passed: boolean; unverified: { where: string; reason: string }[] } } };
};

test('end to end: a warning, and a "not judged" line in the gate', () => {
  const root = repo({
    'package.json': { name: 'svc', dependencies: { jsonwebtoken: '^9.0.3' } },
    'src/tokens.ts': "import jwt from 'jsonwebtoken';\nimport { register } from './registry';\nregister('verify', jwt.verify);\n",
  });
  const { out } = check(root, '--stage', 'accept-new');
  assert.deepEqual(out.findings.filter((f) => f.rule === 'library-use-not-read').map((f) => [f.where, f.level]), [['src/tokens.ts:3', 'warning']]);
  assert.deepEqual(out.gate!.unverified.map((u) => u.where), ['src/tokens.ts:3']);
  assert.match(out.gate!.unverified[0]!.reason, /jsonwebtoken verify is passed to another function here/);
  // What such a call accepts is unknown, so the gate does not pass it.
  assert.equal(out.gate!.passed, false);
  assert.equal(check(root, '--stage', 'accept-new', '--allow-unjudged').out.gate!.passed, true);
  // Declared in the project file, it is judged like a call that was read.
  const declared = (algorithms: string[]) => {
    writeFileSync(join(root, 'pq-migration.json'), JSON.stringify({ sites: [{ file: 'src/tokens.ts', line: 3, algorithms, reason: 'registry.ts passes the list' }] }));
    return check(root, '--stage', 'accept-new').out;
  };
  assert.deepEqual(declared(['HS256']).gate!.unverified, []);
  assert.equal(declared(['HS256']).gate!.passed, true);
  assert.equal(declared(['RS256']).gate!.passed, false);
});

test('a recognised forwarder is not reported: its callers are read instead', () => {
  const root = repo({
    'package.json': { name: 'svc', dependencies: { jsonwebtoken: '^9.0.3' } },
    'src/lib/crypto.ts': "import jwtDep from 'jsonwebtoken';\nexport const crypto = { jwt: () => ({ sign: jwtDep.sign, verify: jwtDep.verify }) };\n",
    'src/a.ts': "import { crypto } from './lib/crypto';\nexport const s = (p: object, k: string) => crypto.jwt().sign(p, k, { algorithm: 'HS256' });\n",
  });
  const { out } = check(root);
  assert.deepEqual(out.findings.filter((f) => f.rule === 'library-use-not-read'), []);
});

test('--package keeps only the packages asked for', () => {
  const root = repo({
    'package.json': { name: 'mono', private: true },
    'packages/a/package.json': { name: 'a', dependencies: { jsonwebtoken: '^9.0.3' } },
    'packages/a/src/x.ts': "import jwt from 'jsonwebtoken';\nexport default { verify: jwt.verify };\n",
    'packages/b/package.json': { name: 'b', dependencies: { jsonwebtoken: '^9.0.3' } },
    'packages/b/src/y.ts': "import jwt from 'jsonwebtoken';\nexport const v = (t: string, k: string) => jwt.verify(t, k, { algorithms: ['HS256'] });\n",
  });
  assert.deepEqual(check(root, '--stage', 'accept-new', '--package', 'packages/b').out.gate!.unverified, []);
  assert.equal(check(root, '--stage', 'accept-new', '--package', 'packages/a').out.gate!.unverified.length, 1);
});

test('medusa: the default import of a library subpath is not the library module', () => {
  assert.deepEqual(
    unreadOf(`import timespan from 'jsonwebtoken/lib/timespan';
export const at = (e: string) => new Date(Math.floor(timespan(e)) * 1000);
export const all = [timespan];
`),
    [],
  );
});
