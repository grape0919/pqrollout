// Patterns the detector got wrong on four more repositories it had never seen
// (results/heldout-3.md), reduced to a few lines each.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { analyzeFile, forwardersIn } from '../src/detect/analyze.ts';
import { isTestFile } from '../src/detect/project.ts';

const algs = (s: { algorithms: { kind: string; values?: string[] } }) => (s.algorithms.kind === 'literal' ? s.algorithms.values!.join('+') : s.algorithms.kind);
const sitesOf = (text: string, forwarders = new Map<string, string>()) =>
  analyzeFile('src/x.ts', text, new Map(), forwarders).sites.map((s) => [s.api, s.key, algs(s)]);

// ---- infisical: the library handed out through the project's own object ----
const WRAPPER = `import crypto from 'node:crypto';
import jwtDep from 'jsonwebtoken';
export const cryptographyFactory = () => {
  const jwt = () => {
    return { sign: jwtDep.sign, verify: jwtDep.verify, decode: jwtDep.decode };
  };
  return { jwt, randomBytes: crypto.randomBytes };
};
`;

test('infisical: a function that returns the library\'s sign and verify is found by name', () => {
  assert.deepEqual([...forwardersIn('src/crypto.ts', WRAPPER)], [['jwt', 'jsonwebtoken']]);
});

test('other shapes of the same thing: a variable, a property, named imports, require', () => {
  const names = (text: string) => [...forwardersIn('a.ts', text).keys()];
  assert.deepEqual(names("import * as j from 'jsonwebtoken';\nexport const tokens = { sign: j.sign, verify: j.verify };\n"), ['tokens']);
  assert.deepEqual(names("import { sign, verify } from 'jsonwebtoken';\nexport const helpers = { jwt: { sign, verify } };\n"), ['jwt']);
  assert.deepEqual(names("const j = require('jsonwebtoken');\nmodule.exports = { signer: { sign: j.sign } };\n"), ['signer']);
  assert.deepEqual(names("import { sign as s } from 'jsonwebtoken';\nexport function tokenTools() { return { sign: s }; }\n"), ['tokenTools']);
});

test('an object with its own sign and verify is not a forwarder', () => {
  const names = (text: string) => [...forwardersIn('a.ts', text).keys()];
  assert.deepEqual(names("import j from 'jsonwebtoken';\nexport const tokens = { sign: (p: object) => j.sign(p, 's'), verify: other.verify };\n"), []);
  assert.deepEqual(names("import crypto from 'node:crypto';\nexport const c = { sign: crypto.sign, verify: crypto.verify };\n"), []);
});

test('infisical: calls through the wrapper are read as calls of the library', () => {
  const f = new Map([['jwt', 'jsonwebtoken']]);
  const text = `import { crypto } from '@app/lib/crypto';
export const a = (t: string, publicKey: string, issuer: string) => crypto.jwt().verify(t, publicKey, { issuer });
export const b = (p: object, sa: { private_key: string }) => crypto.jwt().sign(p, sa.private_key, { algorithm: 'RS256' });
export const c = (t: string, cfg: { AUTH_SECRET: string }) =>
  crypto
    .jwt()
    .verify(t, cfg.AUTH_SECRET);
`;
  assert.deepEqual(sitesOf(text, f), [
    ['jsonwebtoken.verify', 'public-key', 'absent'],
    ['jsonwebtoken.sign', 'public-key', 'RS256'],
    ['jsonwebtoken.verify', 'secret', 'absent'],
  ]);
  assert.deepEqual([...analyzeFile('src/x.ts', text, new Map(), f).libraries], ['jsonwebtoken']);
  // Without a wrapper of that name in the project, nothing is assumed.
  assert.deepEqual(sitesOf(text), []);
});

test('a wrapper name does not catch unrelated sign and verify calls', () => {
  const f = new Map([['jwt', 'jsonwebtoken']]);
  assert.deepEqual(sitesOf("export const a = (k: any, d: Buffer) => k.signer.sign(d);\nexport const b = (kms: any, d: Buffer) => kms.jwtKeys().rotate(d);\n", f), []);
});

function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-heldout3-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
const run = (root: string) => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--json'], { encoding: 'utf8' });
  return JSON.parse(r.stdout) as { sites: { file: string; line: number; api: string }[]; summary: { byClass: Record<string, number>; verdict: string }; findings: { rule: string; level: string }[] };
};

test('infisical, end to end: the wrapper in one file, its callers in others', () => {
  const out = run(
    repo({
      'package.json': { name: 'svc', dependencies: { jsonwebtoken: '^9.0.3' } },
      'src/lib/crypto.ts': WRAPPER,
      'src/services/session.ts': "import { crypto } from '../lib/crypto';\nexport const issue = (p: object, secret: string) => crypto.jwt().sign(p, secret, { expiresIn: '1d' });\n",
      'src/services/oidc.ts': "import { crypto } from '../lib/crypto';\nexport const check = (t: string, publicKey: string) => crypto.jwt().verify(t, publicKey, { issuer: 'https://idp.example' });\n",
      'src/services/session.integration-test.ts': "import { crypto } from '../lib/crypto';\nexport const t = (x: string) => crypto.jwt().verify(x, 'secret');\n",
    }),
  );
  assert.deepEqual(out.sites.map((s) => `${s.file}:${s.api}`).sort(), ['src/services/oidc.ts:jsonwebtoken.verify', 'src/services/session.ts:jsonwebtoken.sign']);
  assert.equal(out.summary.byClass.hmac, 1);
  assert.equal(out.summary.byClass.noAllowlist, 1);
  // The library check applies although no caller imports the library.
  assert.ok(out.findings.some((f) => f.rule === 'verifier-cannot-accept-ml-dsa' && f.level === 'blocker'));
});

// ---- medusa: the library function under another name ----
test('medusa: promisify(jwt.verify) is still jwt.verify', () => {
  assert.deepEqual(
    sitesOf(`import jwt, { type JwtPayload } from 'jsonwebtoken';
import { promisify } from 'util';
const verifyJwt = promisify<string, jwt.Secret | jwt.GetPublicKeyOrSecret, jwt.VerifyOptions, JwtPayload>(jwt.verify);
export class P {
  getSigningKey_ = (header: any, cb: any) => cb(null, 'k');
  async verify_(idToken: string) { return verifyJwt(idToken, this.getSigningKey_, { algorithms: ['RS256'], issuer: 'https://accounts.google.com' }); }
}
`),
    [['jsonwebtoken.verify', 'jwks', 'RS256']],
  );
});

test('other ways to rename a library function: util.promisify, bind, plain assignment, a named import', () => {
  const one = (decl: string, imp = "import jwt from 'jsonwebtoken';") =>
    sitesOf(`${imp}\nimport util, { promisify } from 'node:util';\n${decl}\nexport const f = (t: string, secret: string) => v(t, secret, { algorithms: ['HS256'] });\n`).map((s) => s[0]);
  assert.deepEqual(one('const v = util.promisify(jwt.verify);'), ['jsonwebtoken.verify']);
  assert.deepEqual(one('const v = jwt.verify.bind(jwt);'), ['jsonwebtoken.verify']);
  assert.deepEqual(one('const v = jwt.verify;'), ['jsonwebtoken.verify']);
  assert.deepEqual(one('const v = promisify(verify);', "import { verify } from 'jsonwebtoken';"), ['jsonwebtoken.verify']);
  // promisify of something else is not a JWT call.
  assert.deepEqual(one('const v = promisify(fs.readFile);'), []);
});

// ---- Ghost ----
test('Ghost: a file whose only trace of the library is the word "jsonwebtoken" is not skipped', () => {
  const out = run(
    repo({
      'package.json': { name: 'svc', dependencies: { jsonwebtoken: '^9.0.3' } },
      'src/identity.ts': "import { sign } from 'jsonwebtoken';\nexport const issue = (claims: object, privateKey: string) => sign(claims, privateKey, { algorithm: 'RS256', expiresIn: '5m' });\n",
    }),
  );
  assert.deepEqual(out.sites.map((s) => s.api), ['jsonwebtoken.sign']);
  assert.equal(out.summary.byClass.asymmetric, 1);
});

test('Ghost: jsonwebtoken.sign without an algorithm is HMAC, whatever the key is called', () => {
  const out = run(
    repo({
      'package.json': { name: 'svc', dependencies: { jsonwebtoken: '^9.0.3' } },
      'src/t.js': "const jwt = require('jsonwebtoken');\nmodule.exports.a = (payload, cfg) => jwt.sign(payload, cfg.adminToken, { noTimestamp: true });\nmodule.exports.b = (payload, cfg) => jwt.sign(payload, cfg.adminToken);\n",
    }),
  );
  assert.equal(out.sites.length, 2);
  assert.equal(out.summary.byClass.hmac, 2);
  assert.equal(out.summary.byClass.noAllowlist, 0);
  assert.match(out.summary.verdict, /^Only HMAC/);
});

test('a verifier without an algorithm list is still not assumed to be HMAC', () => {
  const out = run(
    repo({
      'package.json': { name: 'svc', dependencies: { jsonwebtoken: '^9.0.3' } },
      'src/t.js': "const jwt = require('jsonwebtoken');\nmodule.exports.a = (t, cfg) => jwt.verify(t, cfg.adminToken);\n",
    }),
  );
  assert.equal(out.summary.byClass.hmac, 0);
  assert.equal(out.summary.byClass.unresolved, 1);
});

test('Ghost: an Ed25519 constant exported from another file is followed', () => {
  const out = run(
    repo({
      'package.json': { name: 'svc', dependencies: { jose: '^6.2.0' } },
      'src/jws.ts': "export const ALGORITHM = 'Ed25519';\n",
      'src/challenge.ts': "import { compactVerify } from 'jose';\nimport { ALGORITHM } from './jws.ts';\nexport const check = (jws: string, key: CryptoKey) => compactVerify(jws, key, { algorithms: [ALGORITHM] });\n",
    }),
  );
  assert.equal(out.summary.byClass.asymmetric, 1);
  assert.equal(out.summary.byClass.unresolved, 0);
});

test('Ghost: a local declared without a value is not the parameter of another function', () => {
  const a = analyzeFile(
    'src/x.ts',
    `import jwt, { type VerifyOptions } from 'jsonwebtoken';
export const other = (options: object) => options;
export function check(token: string, secret: string, base: VerifyOptions) {
  let options: VerifyOptions;
  options = Object.assign({ audience: /x/ }, base);
  return jwt.verify(token, secret, options);
}
`,
  );
  assert.deepEqual(a.sites[0]!.algorithms, { kind: 'unresolved', why: 'options are not an object literal in this file' });
});

test('infisical: *.integration-test.ts and similar suffixes are test code', () => {
  for (const p of ['src/a/service.integration-test.ts', 'src/a/b.unit-test.js', 'src/a/b.e2e-spec.ts', 'src/a/b.contract-spec.tsx', 'src/a/b.test.mjs']) assert.equal(isTestFile(p), true, p);
  for (const p of ['src/a/latest.ts', 'src/a/attest.ts', 'src/a/load-test-runner.ts', 'src/a/inspect.ts']) assert.equal(isTestFile(p), false, p);
});
