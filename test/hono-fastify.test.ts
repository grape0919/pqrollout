// hono/jwt, hono/jwk and @fastify/jwt: what is read from their calls.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeFile } from '../src/detect/analyze.ts';

const read = (text: string) => {
  const a = analyzeFile('src/x.ts', text);
  return { sites: a.sites.map((s) => `${s.role} ${s.algorithms.kind === 'literal' ? s.algorithms.values.join('+') : s.algorithms.kind} ${s.key}`), unread: a.unread.length };
};
const gate = (all: Record<string, string>) => {
  const dir = mkdtempSync(join(tmpdir(), 'pqr-hf-'));
  for (const [name, text] of Object.entries({ 'package.json': '{"name":"x","dependencies":{"hono":"^4.13.0","@fastify/jwt":"^10.0.0","fastify":"^5"}}', '.nvmrc': '24.11\n', ...all })) {
    mkdirSync(join(dir, name, '..'), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', dir, '--json', '--stage', 'accept-new'], { encoding: 'utf8' });
  assert.ok(r.status === 0 || r.status === 1, r.stderr);
  const j = JSON.parse(r.stdout);
  return { code: r.status, verdict: j.summary.verdict as string, sites: j.sites.length as number, findings: j.findings as { rule: string; where: string; level: string }[] };
};

const HONO = "import { sign, verify, jwt, verifyWithJwks, AlgorithmTypes } from 'hono/jwt';\n";
test('hono/jwt: the algorithm of each call', () => {
  const one = (call: string) => read(`${HONO}export const f = (t: string, publicKey: string, jwtSecret: string, key: string, k: unknown, c: any, alg: string) => ${call};\n`);
  for (const [call, site] of [
    ["verify(t, publicKey, 'RS256')", 'verify RS256 public-key'],
    ["verify(t, publicKey, { alg: 'ES256', iss: 'a' })", 'verify ES256 public-key'],
    ['verify(t, publicKey, AlgorithmTypes.PS256)', 'verify PS256 public-key'],
    ['verify(t, jwtSecret)', 'verify HS256 secret'],
    ['verify(t, c.env.JWT_SECRET, { iss: "a" })', 'verify HS256 secret'],
    ['verify(t, k, alg)', 'verify unresolved unknown'],
    ['verify(t, publicKey, { ...c })', 'verify unresolved public-key'],
    ['sign({}, jwtSecret)', 'sign HS256 secret'],
    ['sign({}, key)', 'sign HS256 unknown'],
    ['sign({}, k)', 'sign unresolved unknown'], // may be a JWK, which brings its own algorithm
    ["sign({}, k, 'ES256')", 'sign ES256 unknown'],
    ["jwt({ secret: c.env.JWT_SECRET, alg: 'HS256' })", 'verify HS256 secret'],
    ["jwt({ secret: (ctx) => ctx.env.JWT_SECRET, alg: 'HS256' })", 'verify HS256 secret'],
    ["jwt({ secret: publicKey, alg: 'RS256' })", 'verify RS256 public-key'],
    ["verifyWithJwks(t, { jwks_uri: 'https://a.example/jwks', allowedAlgorithms: ['RS256', 'ES256'] })", 'verify RS256+ES256 jwks'],
  ] as const) assert.deepEqual(one(call), { sites: [site], unread: 0 }, call);
});

test('hono/jwk', () => {
  const one = (options: string) => read(`import { jwk } from 'hono/jwk';\nexport const m = (o: any) => jwk(${options});\n`);
  assert.deepEqual(one("{ jwks_uri: 'https://a.example/jwks', alg: ['RS256'] }"), { sites: ['verify RS256 jwks'], unread: 0 });
  assert.deepEqual(one('{ keys: () => getKeys() }'), { sites: ['verify absent jwks'], unread: 0 });
  assert.deepEqual(one('o'), { sites: ['verify unresolved jwks'], unread: 0 });
});

test('hono: the same functions under other paths, and uses that are not followed', () => {
  assert.deepEqual(read("import { Jwt } from 'hono/utils/jwt';\nexport const v = (t: string, publicKey: string) => Jwt.verify(t, publicKey, 'RS256');\n"), { sites: ['verify RS256 public-key'], unread: 0 });
  assert.deepEqual(read("import { verify } from 'hono/utils/jwt/jwt';\nexport const v = (t: string, publicKey: string) => verify(t, publicKey, 'RS256');\n"), { sites: ['verify RS256 public-key'], unread: 0 });
  assert.deepEqual(read("import { verify } from 'jsr:@hono/hono/jwt';\nexport const v = (t: string, publicKey: string) => verify(t, publicKey, 'RS256');\n"), { sites: ['verify RS256 public-key'], unread: 0 });
  assert.equal(read("import { Jwt } from 'hono/utils/jwt';\nexport const p = (t: string) => Jwt.decode(t);\n").unread, 0);
  assert.equal(read("import { verify } from 'hono/jwt';\nexport const v = wrap(verify);\n").unread, 1);
  assert.equal(read("import { Jwt } from 'hono/utils/jwt';\nexport const all = { Jwt };\n").unread, 1);
  // Names that only look like the import.
  assert.equal(read("import { jwt } from 'hono/jwt';\nexport interface X { jwt: string; verify(a: string): void }\nexport const f = async () => { const jwt = await make(); return jwt.token; };\n").unread, 0);
});

test('@fastify/jwt: the options the plugin is registered with', () => {
  const secret = { sites: ['verify absent secret', 'sign HS256 secret'], unread: 0 };
  for (const text of [
    "import fastifyJwt from '@fastify/jwt';\nexport const r = (app: any) => app.register(fastifyJwt, { secret: process.env.JWT_SECRET });\n",
    "import { fastifyJwt } from '@fastify/jwt';\nexport const r = (app: any) => app.register(fastifyJwt as any, { secret: 'keep-it-to-yourself' });\n",
    "const jwt = require('@fastify/jwt');\nmodule.exports = (app) => app.register(jwt, { secret: process.env.TOKEN ?? 'dev' });\n",
    "module.exports = (app) => app.register(require('@fastify/jwt'), { secret: 'dev' });\n",
    "export const r = async (app: any) => { await app.register(import('@fastify/jwt'), { secret: 'dev' }); };\n",
    "import * as jwt from '@fastify/jwt';\nconst options = { secret: 'dev' };\nexport const r = (app: any) => app.register(jwt.default, () => (options));\n",
  ]) assert.deepEqual(read(text), secret, text);
  const one = (options: string) => read(`import fastifyJwt from '@fastify/jwt';\nexport const r = (app: any, pub: string, pem: string, o: any) => app.register(fastifyJwt, ${options});\n`);
  assert.deepEqual(one("{ secret: { public: pub }, verify: { algorithms: ['RS256'] } }").sites, ['verify RS256 public-key']);
  assert.deepEqual(one("{ secret: { public: pub, private: pem }, sign: { algorithm: 'ES256' }, verify: { algorithms: ['ES256'] } }").sites, ['verify ES256 public-key', 'sign ES256 public-key']);
  assert.deepEqual(one('{ secret: { public: pub } }').sites, ['verify absent public-key']);
  assert.deepEqual(one('{ secret: (req, token) => jwks.getPublicKey(token) }').sites[0], 'verify absent jwks');
  assert.deepEqual(one('o').sites, ['verify unresolved unknown', 'sign unresolved unknown']);
  assert.deepEqual(one('{ ...o, secret: pub }').sites[0], 'verify unresolved unknown');
  assert.deepEqual(one("{ secret: { public: pub }, verify: o }").sites, ['verify unresolved public-key']);
  assert.equal(read("import fastifyJwt from '@fastify/jwt';\nexport default wrap(fastifyJwt);\n").unread, 1);
});

test('@fastify/jwt: options given at a call count only where the plugin is used', () => {
  const route = "export const r = async (request: any, reply: any, app: any) => {\n  await request.jwtVerify();\n  await request.jwtVerify({ onlyCookie: true });\n  await reply.jwtSign({ a: 1 }, { expiresIn: '1h' });\n  app.jwt.sign({ a: 1 }, (err: Error) => err);\n  await request.jwtVerify({ verify: { key: publicKey, algorithms: ['RS256'] } });\n};\n";
  assert.deepEqual(read(route).sites, ['verify RS256 public-key']);
  const plugin = { 'src/plugin.ts': "import fastifyJwt from '@fastify/jwt';\nexport const r = (app: any) => app.register(fastifyJwt, { secret: process.env.JWT_SECRET });\n" };
  const mixed = gate({ ...plugin, 'src/route.ts': route });
  assert.match(mixed.verdict, /^Not ready/);
  assert.equal(mixed.code, 1);
  const without = gate({ 'src/route.ts': route });
  assert.equal(without.sites, 0);
  assert.equal(gate({ ...plugin, 'src/route.ts': 'export const r = (request: any) => request.jwtVerify();\n' }).code, 0);
});

test('the gate: shared secrets pass, public keys do not, and the version is that of hono', () => {
  const hmac = gate({ 'src/a.ts': `${HONO}export const v = (t: string, c: any) => verify(t, c.env.JWT_SECRET, 'HS256');\n` });
  assert.equal(hmac.code, 0);
  assert.match(hmac.verdict, /^Only HMAC/);
  const rsa = gate({ 'src/a.ts': "import { Jwt } from 'hono/utils/jwt';\nexport const v = (t: string, publicKey: string) => Jwt.verify(t, publicKey, 'RS256');\n" });
  assert.equal(rsa.code, 1);
  assert.match(rsa.verdict, /^Not ready/);
  const library = rsa.findings.find((f) => f.rule === 'verifier-cannot-accept-ml-dsa');
  assert.match(library?.where ?? '', /^hono\/jwt@4\.13\.0/);
  assert.equal(library?.level, 'blocker');
  // Depending on hono alone says nothing about tokens.
  const none = gate({ 'src/a.ts': "import { Hono } from 'hono';\nexport const app = new Hono();\n" });
  assert.equal(none.code, 0);
  assert.ok(!none.findings.some((f) => f.where.includes('hono')));
});
