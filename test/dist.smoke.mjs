// Smoke test for the built package (dist/), the thing a user actually installs.
// Plain JavaScript on purpose: it must run on every Node the package claims to
// support (>=20), including those that cannot run the TypeScript sources.
//
//   npm run test:dist            build, then run this on the current Node
//   npx -y node@20 --test test/dist.smoke.mjs     another runtime (build first)
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';

const CLI = 'dist/cli.js';
const F = 'fixtures/stages';

const run = (...args) => {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
  return { code: r.status, out: r.stdout, err: r.stderr };
};
// Async variant: the probe tests serve HTTP from this process, so it must not block.
const runAsync = (...args) =>
  new Promise((done) => {
    const child = spawn(process.execPath, [CLI, ...args]);
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (err += d));
    child.on('close', (code) => done({ code, out, err }));
  });

before(() => {
  assert.ok(existsSync(CLI), 'dist/cli.js is missing: run "npm run build" first');
});

test('built files carry no TypeScript-only import paths', () => {
  for (const f of ['cli.js', 'detect/cli.js', 'fleet/cli.js', 'probe/cli.js']) {
    const text = readFileSync(`dist/${f}`, 'utf8');
    assert.doesNotMatch(text, /from\s+['"]\.[^'"]*\.ts['"]/, `${f} still imports a .ts file`);
  }
});

test('--help prints usage and exits 0; no command exits 2; unknown command exits 2', () => {
  const help = run('--help');
  assert.equal(help.code, 0);
  assert.match(help.out, /pqrollout check <dir>/);
  assert.equal(run().code, 2);
  const unknown = run('nonsense');
  assert.equal(unknown.code, 2);
  assert.match(unknown.err, /Unknown command "nonsense"/);
});

test('check: a prepared project passes its stage (exit 0)', () => {
  const r = run('check', `${F}/accept-new`, '--stage', 'accept-new', '--json');
  assert.equal(r.code, 0, r.err);
  assert.equal(JSON.parse(r.out).gate.passed, true);
});

test('check: the unprepared sample app fails (exit 1) and names the reasons', () => {
  const r = run('check', 'fixtures/sample-app', '--stage', 'accept-new', '--json');
  assert.equal(r.code, 1);
  const { gate } = JSON.parse(r.out);
  assert.equal(gate.passed, false);
  assert.ok(gate.violations.length > 0);
});

test('check: human-readable output states the verdict', () => {
  assert.match(run('check', `${F}/emit-new`, '--stage', 'emit-new').out, /PASS/);
  assert.match(run('check', 'fixtures/sample-app', '--stage', 'accept-new').out, /FAIL/);
});

test('check: a directory that does not exist is a usage error (exit 2)', () => {
  assert.equal(run('check', 'no-such-directory').code, 2);
});

test('fleet: the built command finds and runs the built check command', () => {
  const r = run('fleet', '--json', '--issuer', `${F}/emit-new`, '--verifier', `${F}/accept-new`, '--verifier', `${F}/reject-old`);
  assert.equal(r.code, 0, r.err);
  const j = JSON.parse(r.out);
  assert.equal(j.reached, 'emit-new');
  assert.deepEqual(j.broken, []);
});

test('fleet: a broken combination exits 1', () => {
  const r = run('fleet', '--json', '--issuer', `${F}/emit-new`, '--verifier', 'fixtures/sample-app');
  assert.equal(r.code, 1);
  assert.equal(JSON.parse(r.out).broken.length, 1);
});

// A stand-in issuer: static discovery document and JWKS, no network needed.
let server;
let base;
const rsaKey = { kty: 'RSA', kid: 'rsa-1', use: 'sig', alg: 'RS256', n: 'sXch', e: 'AQAB' };
const akpKey = { kty: 'AKP', kid: 'pq-1', use: 'sig', alg: 'ML-DSA-65', pub: 'AAAA' };
before(async () => {
  server = createServer((req, res) => {
    const [, variant, ...rest] = req.url.split('/');
    const path = rest.join('/');
    const pq = variant === 'pq';
    const body =
      path === '.well-known/openid-configuration'
        ? {
            issuer: `${base}/${variant}`,
            jwks_uri: `${base}/${variant}/jwks`,
            id_token_signing_alg_values_supported: pq ? ['RS256', 'ML-DSA-65'] : ['RS256'],
          }
        : path === 'jwks'
          ? { keys: pq ? [rsaKey, akpKey] : [rsaKey] }
          : undefined;
    if (!body) return res.writeHead(404).end();
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'max-age=600' }).end(JSON.stringify(body));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server?.close());

test('probe: reads a classical issuer; --expect advertised then fails (exit 1)', async () => {
  const ok = await runAsync('probe', `${base}/classical`, '--json');
  assert.equal(ok.code, 0, ok.err);
  assert.equal(JSON.parse(ok.out).state, 'classical only');
  assert.equal((await runAsync('probe', `${base}/classical`, '--expect', 'advertised')).code, 1);
});

test('probe: reads an issuer that publishes and advertises the target', async () => {
  const r = await runAsync('probe', `${base}/pq`, '--json', '--expect', 'advertised');
  assert.equal(r.code, 0, r.out + r.err);
  assert.equal(JSON.parse(r.out).state, 'target key published and advertised');
});

test('probe: an address that answers 404 is a read error (exit 2)', async () => {
  assert.equal((await runAsync('probe', `${base}/missing/x/y`)).code, 2);
});

test('fleet: a running issuer that still publishes only classical keys holds the group back', async () => {
  const r = await runAsync('fleet', '--json', '--issuer', `${F}/emit-new`, '--issuer-url', `${base}/classical`, '--verifier', `${F}/accept-new`);
  const j = JSON.parse(r.out);
  assert.notEqual(j.reached, 'emit-new');
});

test('--version prints the version in package.json', () => {
  const r = run('--version');
  assert.equal(r.code, 0);
  assert.equal(r.out.trim(), JSON.parse(readFileSync('package.json', 'utf8')).version);
});
