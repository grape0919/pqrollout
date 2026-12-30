// What the tenth check on unseen repositories found (results/heldout-10.md).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeFile } from '../src/detect/analyze.ts';

const project = (all: Record<string, string>) => {
  const dir = mkdtempSync(join(tmpdir(), 'pqr-h10-'));
  for (const [name, text] of Object.entries({ 'package.json': '{"name":"x","dependencies":{"jsonwebtoken":"^9","jose":"^6.2.0","jsrsasign":"^11"}}', '.nvmrc': '24.11\n', ...all })) {
    mkdirSync(join(dir, name, '..'), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  return dir;
};
const gate = (all: Record<string, string>, ...args: string[]) => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', project(all), '--json', '--stage', 'accept-new', ...args], { encoding: 'utf8' });
  assert.ok(r.status === 0 || r.status === 1, r.stderr);
  const j = JSON.parse(r.stdout);
  return { code: r.status, verdict: j.summary.verdict as string, sites: j.sites as { file: string }[], rules: j.findings.map((f: { rule: string }) => f.rule) as string[], unverified: j.gate.unverified as { where: string; reason: string; fails?: boolean }[] };
};
const read = (text: string) => {
  const a = analyzeFile('src/x.ts', text);
  return { sites: a.sites.map((s) => `${s.role} ${s.algorithms.kind === 'literal' ? s.algorithms.values.join('+') : s.algorithms.kind}`), unread: a.unread.length };
};

const HMAC_SIGN = "import jwt from 'jsonwebtoken';\nexport const issue = (key: string) => jwt.sign({}, key, { algorithm: 'HS256' });\n";
const UNKNOWN = "import jwt from 'jsonwebtoken';\nexport const check = (token: string, key: string) => jwt.verify(token, key);\n";
const PEM = "import jwt from 'jsonwebtoken';\nexport const check = (token: string, publicKey: string) => jwt.verify(token, publicKey, { algorithms: ['RS256'] });\n";

test('a verifier whose key may be a secret does not make an HMAC project "not ready" (FluidFramework)', () => {
  const r = gate({ 'src/sign.ts': HMAC_SIGN, 'src/check.ts': UNKNOWN });
  assert.match(r.verdict, /^Could not tell from the code whether public-key JWTs are used/);
  assert.equal(r.code, 1, 'and it does not pass either');
  assert.deepEqual(r.unverified.map((u) => [u.where, u.fails, /shared secret or a public key/.test(u.reason)]), [['src/check.ts:2', true, true]]);
  const declared = (alg: string) => gate({ 'src/sign.ts': HMAC_SIGN, 'src/check.ts': UNKNOWN, 'pq-migration.json': JSON.stringify({ sites: [{ file: 'src/check.ts', algorithms: [alg], reason: 'tenant keys' }] }) });
  assert.equal(declared('HS256').code, 0);
  assert.equal(declared('RS256').code, 1);
});

test('with public-key tokens elsewhere in the project it is judged as before', () => {
  const r = gate({ 'src/pem.ts': PEM, 'src/check.ts': UNKNOWN });
  assert.match(r.verdict, /^Not ready/);
  assert.ok(r.rules.includes('no-algorithm-allowlist'));
});

test('jose without a list takes either kind of key, so it still passes accept-new', () => {
  const r = gate({ 'src/check.ts': "import { jwtVerify } from 'jose';\nexport const check = (token: string, key: CryptoKey) => jwtVerify(token, key);\n" });
  assert.equal(r.code, 0);
  assert.ok(r.rules.includes('no-algorithm-allowlist'));
});

test('a bundle is named, not read, unless there is nothing else', () => {
  const bundle = `const a=1;${"x('jsonwebtoken').verify(t,publicKey,{algorithms:['RS256']});".repeat(1000)}`;
  const r = gate({ 'src/sign.ts': HMAC_SIGN, 'bundle/tool.cjs': bundle });
  assert.equal(r.code, 0);
  assert.ok(r.rules.includes('bundle-not-read'));
  assert.deepEqual(r.unverified.map((u) => [u.where, u.fails]), [['bundle/tool.cjs', undefined]]);
  const alone = gate({ 'server.js': `const jwt=require('jsonwebtoken');jwt.verify(t,publicKey,{algorithms:['RS256']});${'f();'.repeat(20_000)}` });
  assert.equal(alone.code, 1);
  assert.equal(alone.sites.length, 1);
});

test('jsrsasign counts as read when each of its calls was', () => {
  const sign = "import { KJUR } from 'jsrsasign';\nexport const t = (claims: object, key: string) => KJUR.jws.JWS.sign(null, JSON.stringify({ alg: 'HS256', typ: 'JWT' }), claims, { utf8: key });\n";
  assert.equal(gate({ 'src/t.ts': sign }).code, 0);
  assert.equal(gate({ 'src/t.ts': `${sign}export const v = (t: string, k: string) => KJUR.jws.JWS.verifyJWT(t, k, { alg: ['RS256'] });\n` }).code, 1);
  assert.equal(gate({ 'src/t.ts': `${sign}export const u = (a: string, h: string, k: string) => KJUR.jws.JWS.sign(a, h, {}, k);\n` }).code, 1);
});

test('the Dockerfile of a mock server is not the runtime (hexclave)', () => {
  const docker = 'FROM node:22-slim\nCOPY server.mjs .\nCMD ["node", "server.mjs"]\n';
  assert.ok(!gate({ 'src/pem.ts': PEM, 'docker/dependencies/gcp-mock/Dockerfile': docker }).rules.includes('runtime-lacks-ml-dsa'));
  assert.ok(gate({ 'src/pem.ts': PEM, 'docker/backend/Dockerfile': docker }).rules.includes('runtime-lacks-ml-dsa'));
});

test('a function that only loads the library is followed at its calls (open-connector)', () => {
  const use = "export async function v(t: string, k: CryptoKey) { const { jwtVerify } = await lib(); return jwtVerify(t, k, { algorithms: ['ES256'] }); }\n";
  for (const loader of ["async function lib() { return import('jose'); }\n", "const lib = async () => import('jose');\n", "const lib = () => { return import('jose'); };\n", "function lib(): Promise<typeof J> { return import('jose') as Promise<typeof J>; }\n"]) {
    assert.deepEqual(read(loader + use), { sites: ['verify ES256'], unread: 0 }, loader);
  }
  // Handed to other files, or used in a way that is not followed: still reported.
  assert.equal(read("export async function lib() { return import('jose'); }\n" + use).unread, 1);
  assert.ok(read("async function lib() { return import('jose'); }\nexport const all = { lib };\n" + use).unread > 0);
  assert.ok(read("async function lib() { return import('jose'); }\nexport const x = async () => give(await lib());\n").unread > 0);
});

test('an algorithm held in a field that the file settles (mirotalk)', () => {
  const service = (field: string, rest = '', open = 'class') => `import jwt from 'jsonwebtoken';\n${open} S { ${field} verify(t: string) { return jwt.verify(t, this.secret, { algorithms: [this.algorithm] }); } }\n${rest}`;
  const build = "constructor(secret, algorithm = 'HS256') { this.secret = secret; this.algorithm = algorithm; }";
  assert.deepEqual(read(service(build, 'export const s = new S(secret);')).sites, ['verify HS256']);
  assert.deepEqual(read(service("private readonly algorithm = 'ES256';")).sites, ['verify ES256']);
  for (const [text, why] of [
    [service(build, "export const s = new S(secret, 'RS256');"), 'built with another one'],
    [service(build, 'export const s = new S(...args);'), 'arguments that are not seen'],
    [service(build, 'export const s = new S(secret);', 'export class'), 'exported'],
    [service(build, 'export const s = new S(secret); module.exports = S;'), 'handed out'],
    [service(build), 'never built here'],
    [service(build, 'export const s = new S(secret); s.algorithm = other;'), 'set from outside'],
    [service("algorithm = 'ES256';"), 'open field'],
    [service("private algorithm = 'ES256'; set(a) { this.algorithm = a; }"), 'set again'],
  ] as const) assert.deepEqual(read(text).sites, ['verify unresolved'], why);
});

test('a spread that is written in the call says whether it sets the algorithms (hexclave)', () => {
  const v = (spread: string) => read(`import { jwtVerify } from 'jose';\nexport const v = (t, publicKey) => jwtVerify(t, publicKey, { issuer, ${spread} });\n`).sites;
  assert.deepEqual(v('...aud == null ? {} : { audience: aud }'), ['verify absent']);
  assert.deepEqual(v('...(aud && { audience: aud })'), ['verify absent']);
  assert.deepEqual(v("...(strict ? { algorithms: ['ES256'] } : {})"), ['verify unresolved']);
  assert.deepEqual(v('...options'), ['verify unresolved']);
  assert.deepEqual(v('...(aud ? { ...options } : {})'), ['verify unresolved']);
  const s = "import { SignJWT } from 'jose';\nexport const s = (privateKey) => new SignJWT({}).setProtectedHeader({ typ: 'JWT', ...(x ? { alg: 'ES256' } : {}) }).sign(privateKey);\n";
  assert.deepEqual(read(s).sites, ['sign unresolved']);
});
