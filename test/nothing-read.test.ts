// A directory with nothing to read: a wrong path in CI, or a project in another language.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const check = (dir: string, ...args: string[]) => spawnSync(process.execPath, ['src/detect/cli.ts', dir, ...args], { encoding: 'utf8' });
const empty = () => mkdtempSync(join(tmpdir(), 'pqr-nothing-'));
const python = () => {
  const dir = empty();
  writeFileSync(join(dir, 'a.py'), "import jwt\njwt.decode(t, k, algorithms=['RS256'])\n");
  return dir;
};

for (const [name, make] of [['an empty directory', empty], ['a Python project', python]] as const) {
  test(`${name}: says that nothing was read, and the gate does not pass`, () => {
    const dir = make();
    const plain = check(dir);
    assert.equal(plain.status, 0);
    assert.match(plain.stdout, /VERDICT: No JavaScript or TypeScript file was found/);
    assert.doesNotMatch(plain.stdout, /runtime-unknown/);
    const gate = check(dir, '--stage', 'accept-new');
    assert.equal(gate.status, 1);
    assert.match(gate.stdout, /Nothing was read/);
    assert.equal(check(dir, '--stage', 'accept-new', '--allow-unjudged').status, 0);
  });
}

test('a JavaScript project without JWT code is still not applicable', () => {
  const dir = empty();
  writeFileSync(join(dir, 'a.js'), 'console.log(1);\n');
  const r = check(dir, '--stage', 'accept-new');
  assert.equal(r.status, 0);
  assert.match(r.stdout, /NOT APPLICABLE/);
  assert.match(r.stdout, /other languages is not read/);
});

const files = (all: Record<string, string>) => {
  const dir = empty();
  for (const [name, text] of Object.entries(all)) {
    mkdirSync(join(dir, name, '..'), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  return dir;
};
interface Out {
  summary: { verdict: string };
  gate: { applicable: boolean; passed: boolean; unverified: { where: string; reason: string; fails?: boolean }[]; violations: { rule: string; where: string }[]; external: { where: string }[] };
  findings: { rule: string; where: string; message: string }[];
  sites: { file: string; api: string; key: string }[];
}
const gate = (dir: string, ...args: string[]) => {
  const r = check(dir, '--json', '--stage', 'accept-new', ...args);
  return { code: r.status, ...(JSON.parse(r.stdout) as Out) };
};
const declare = (sites: object[], rest: object = {}) => JSON.stringify({ sites, ...rest });

// ---- token code in another language ----
const MANIFESTS: [string, string, string, string][] = [
  ['Rust', 'native/Cargo.toml', '[package]\nname = "n"\n[dependencies]\njsonwebtoken = "9"\n', 'jsonwebtoken'],
  ['Go', 'go.mod', 'module x\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.3.0\n)\n', 'golang-jwt'],
  ['Go', 'svc/go.mod', 'module x\nrequire github.com/coreos/go-oidc/v3 v3.1.0\n', 'go-oidc'],
  ['Python', 'requirements.txt', 'django==5\nPyJWT[crypto]==2.15.1\n', 'PyJWT'],
  ['Python', 'api/pyproject.toml', '[project]\ndependencies = [\n  "joserfc==1.7.6",\n]\n', 'joserfc'],
  ['Python', 'api/pyproject.toml', '[project]\ndependencies = ["fastapi", "python-jose>=3"]\n', 'python-jose'],
  ['Python', 'api/pyproject.toml', '[tool.poetry.dependencies]\npyjwt = "^2"\n', 'pyjwt'],
  ['Java or Kotlin', 'pom.xml', '<dependency><groupId>io.jsonwebtoken</groupId><artifactId>jjwt-api</artifactId></dependency>', 'io.jsonwebtoken'],
  ['Java or Kotlin', 'app/build.gradle.kts', 'implementation("com.auth0:java-jwt:4.5.0")\n', 'java-jwt'],
];
for (const [language, name, text, library] of MANIFESTS) {
  test(`${language}: ${library} in ${name} is named and fails the gate until it is declared`, () => {
    const all = { 'web/a.js': 'console.log(1);\n', [name]: text };
    const r = gate(files(all));
    assert.equal(r.code, 1);
    assert.match(r.summary.verdict, new RegExp(`but ${language} code here depends on a JWT library`));
    assert.deepEqual(r.gate.unverified.map((u) => [u.where, u.fails, u.reason.includes(library)]), [[name, true, true]]);
    assert.equal(gate(files(all), '--allow-unjudged').code, 0);
    const site = { file: name, reason: 'read by hand' };
    const hmac = gate(files({ ...all, 'pq-migration.json': declare([{ ...site, algorithms: ['HS256'] }]) }));
    assert.deepEqual([hmac.code, hmac.gate.applicable], [0, false]);
    const classical = gate(files({ ...all, 'pq-migration.json': declare([{ ...site, algorithms: ['RS256'] }]) }));
    assert.deepEqual(classical.gate.violations.map((v) => v.rule), ['verifier-does-not-accept-target']);
    const foreign = gate(files({ ...all, 'pq-migration.json': JSON.stringify({ external: [{ name: 'Partner', paths: [name] }] }) }));
    assert.equal(foreign.code, 0);
  });
}
test('a service in another language only, with its algorithms declared, is judged on them', () => {
  const r = gate(files({ 'pyproject.toml': '[project]\ndependencies = ["pyjwt"]\n', 'pq-migration.json': declare([{ file: 'pyproject.toml', algorithms: ['RS256', 'ML-DSA-65'], reason: 'read by hand' }]) }));
  assert.deepEqual([r.code, r.gate.applicable], [0, true]);
});
test('manifests that do not ask for a JWT library are not named', () => {
  const r = gate(files({
    'a.js': 'console.log(1);\n',
    'go.mod': 'module x\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.3.0 // indirect\n)\n',
    'requirements-dev.txt': 'pyjwt\n',
    'pyproject.toml': '[project]\nname = "jwt-thing"\ndependencies = ["django"]\n# pyjwt is not used\n',
    'pom.xml': '<artifactId>guava</artifactId>',
  }));
  assert.deepEqual([r.code, r.gate.unverified], [0, []]);
});

// ---- a general JWT library whose calls are not read ----
const ELYSIA = { 'package.json': JSON.stringify({ name: 'a', dependencies: { '@elysiajs/jwt': '^1' } }), 'src/a.ts': "import { jwt } from '@elysiajs/jwt';\nexport const p = jwt({ secret: process.env.JWT_SECRET!, alg: 'HS256' });\n" };
test('a JWT library whose calls are not read fails the gate until it is declared', () => {
  const r = gate(files(ELYSIA));
  assert.deepEqual([r.code, r.gate.unverified.map((u) => u.where)], [1, ['src/a.ts']]);
  assert.equal(gate(files(ELYSIA), '--allow-unjudged').code, 0);
  const declared = gate(files({ ...ELYSIA, 'pq-migration.json': declare([{ file: 'src/a.ts', algorithms: ['HS256'], reason: 'the alg option' }]) }));
  assert.deepEqual([declared.code, declared.gate.unverified], [0, []]);
  assert.ok(!declared.findings.some((f) => f.rule === 'declaration-unused'));
});
test('each file that uses it needs its own declaration', () => {
  const r = gate(files({ ...ELYSIA, 'src/b.ts': ELYSIA['src/a.ts'], 'pq-migration.json': declare([{ file: 'src/a.ts', algorithms: ['HS256'], reason: 'the alg option' }]) }));
  assert.deepEqual([r.code, r.gate.unverified.map((u) => u.where)], [1, ['src/b.ts']]);
});
test('a library that checks tokens of another party is named and does not fail the gate', () => {
  const r = gate(files({ 'package.json': JSON.stringify({ name: 'a', dependencies: { 'google-auth-library': '^10' } }), 'a.ts': "import { OAuth2Client } from 'google-auth-library';\nexport const c = new OAuth2Client();\n" }));
  assert.deepEqual([r.code, r.gate.unverified.length], [0, 1]);
});

// ---- example projects next to the product (keystone, nhost) ----
const EXAMPLES = {
  'package.json': JSON.stringify({ name: 'a', dependencies: { jose: '^6.1.0' } }),
  'src/a.ts': "import { jwtVerify } from 'jose';\nexport const v = (t: string, secret: Uint8Array) => jwtVerify(t, secret, { algorithms: ['HS256'] });\n",
  'examples/x/package.json': JSON.stringify({ name: 'x', dependencies: { jose: '^6.1.0' } }),
  'examples/x/b.ts': "import { jwtVerify } from 'jose';\nexport const v = (t: string, k: CryptoKey) => jwtVerify(t, k, { algorithms: ['RS256'] });\n",
};
test('example code is named and left out of the verdict and the gate', () => {
  const r = gate(files(EXAMPLES));
  assert.deepEqual([r.code, r.sites.map((s) => s.file)], [0, ['src/a.ts']]);
  assert.match(r.summary.verdict, /^Only HMAC/);
  assert.equal(r.findings.find((f) => f.rule === 'example-code-left-out')?.where, 'examples/x/b.ts');
});
test('example code is read when it is what was asked for', () => {
  const dir = files(EXAMPLES);
  assert.equal(gate(dir, '--include-tests').code, 1);
  assert.equal(gate(dir, '--package', 'examples/x').code, 1);
  assert.equal(gate(join(dir, 'examples', 'x')).code, 1);
  const { 'src/a.ts': _, ...only } = EXAMPLES;
  assert.equal(gate(files(only)).code, 1);
});

// ---- misread in the ninth check ----
test('nhost: the key of a parsed record is not taken for a shared secret because of its name', () => {
  const verify = (setup: string, key: string) => gate(files({
    'package.json': JSON.stringify({ name: 'a', dependencies: { jsonwebtoken: '^9' } }),
    'a.ts': `import jwt from 'jsonwebtoken';\nexport const v = (t: string) => {\n  ${setup}\n  return jwt.verify(t, ${key});\n};\n`,
  }));
  const r = verify("const jwtSecret = JSON.parse(process.env['NHOST_JWT_SECRET']!);", 'jwtSecret.key');
  assert.deepEqual([r.code, r.sites[0]!.key], [1, 'unknown']);
  assert.equal(verify("const config = JSON.parse(process.env['CONFIG']!);", 'config.jwtSecret').code, 0);
  assert.equal(verify('const jwtSecret = process.env.JWT_SECRET!;', 'jwtSecret').code, 0);
  // Infisical: a service account's private key says itself what it is.
  assert.equal(verify("const account = JSON.parse(process.env['ACCOUNT']!);", 'account.private_key').sites[0]!.key, 'public-key');
});
test('open-pencil: an exported constant that hands on a constant of its file', () => {
  const r = gate(files({
    'package.json': JSON.stringify({ name: 'a', engines: { node: '>=24.7' }, dependencies: { jose: '^6.1.0' } }),
    'keys.ts': "const ALGORITHM = 'ES256'\n\nexport const SIGNING_ALGORITHM = ALGORITHM\n",
    'a.ts': "import { SignJWT } from 'jose';\nimport { SIGNING_ALGORITHM } from '#x/keys';\nexport const s = (k: CryptoKey) => new SignJWT({}).setProtectedHeader({ alg: SIGNING_ALGORITHM }).sign(k);\n",
  }));
  assert.deepEqual((r.sites[0] as unknown as { algorithms: object }).algorithms, { kind: 'literal', values: ['ES256'] });
});
