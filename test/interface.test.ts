// The stable interface: the shipped schemas describe what the commands write and accept, and
// docs/rules.md lists every rule id the code can emit. A field, key or rule added without
// updating them fails here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { loadSchema, validate, type Schema } from '../src/schema.ts';

const SCHEMAS = readdirSync('schema').filter((f) => f.endsWith('.schema.json'));
const ok = (value: unknown, name: string, what = name) => assert.deepEqual(validate(value, loadSchema(name)), [], `${what} does not fit ${name}`);

function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-interface-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
const json = (script: string, ...args: string[]) => {
  const r = spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' });
  assert.ok(r.status === 0 || r.status === 1, `${script} ${args.join(' ')} exited ${r.status}: ${r.stderr}`);
  return JSON.parse(r.stdout) as Record<string, unknown>;
};

test('every schema is JSON Schema 2020-12 and every reference in it resolves', () => {
  assert.deepEqual(SCHEMAS.sort(), [
    'check-output.schema.json',
    'fleet-output.schema.json',
    'pq-baseline.schema.json',
    'pq-fleet.schema.json',
    'pq-migration.schema.json',
    'probe-output.schema.json',
  ]);
  for (const name of SCHEMAS) {
    const s = loadSchema(name);
    assert.equal(s.$schema, 'https://json-schema.org/draft/2020-12/schema', name);
    assert.equal(s.$id, `pqrollout/${name}`);
    const refs = JSON.stringify(s).match(/"\$ref":"[^"]+"/g) ?? [];
    for (const r of refs) {
      const def = /#\/\$defs\/([^"]+)/.exec(r)?.[1];
      assert.ok(def && s.$defs?.[def], `${name}: ${r} does not resolve`);
    }
  }
});

// ---- check ----
const TOKENS = [
  "import jwt from 'jsonwebtoken';",
  "export const check = (t: string, k: string) => jwt.verify(t, k, { algorithms: ['RS256'] });",
  'export const issue = (p: object, k: string, algorithm: jwt.Algorithm) => jwt.sign(p, k, { algorithm });',
  "export const open = (t: string, k: string) => jwt.verify(t, k);",
  "res.cookie('id_token', 'x');",
  '',
].join('\n');

test('check --json fits the schema: plain, gated, declared, by package', () => {
  ok(json('src/detect/cli.ts', 'fixtures/sample-app', '--json'), 'check-output.schema.json', 'sample-app');
  ok(json('src/detect/cli.ts', 'fixtures/sample-app', '--json', '--stage', 'reject-old'), 'check-output.schema.json', 'sample-app at reject-old');
  const root = repo({
    'package.json': { name: 'mono', workspaces: ['services/*'], engines: { node: '>=20' } },
    '.nvmrc': '22',
    'services/a/package.json': { name: 'a', dependencies: { jsonwebtoken: '^9.0.2' } },
    'services/a/src/tokens.ts': TOKENS,
    'services/b/package.json': { name: 'b', dependencies: { jose: '^6.1.0' } },
    'services/b/src/v.ts': "import { jwtVerify, createRemoteJWKSet } from 'jose';\nconst jwks = createRemoteJWKSet(new URL('https://accounts.google.com/.well-known/jwks'));\nexport const v = (t: string) => jwtVerify(t, jwks, { issuer: 'https://accounts.google.com', algorithms: ['RS256', 'ML-DSA-65'] });\n",
    'pq-migration.json': {
      $schema: './node_modules/pqrollout/schema/pq-migration.schema.json',
      stage: 'accept-new',
      sites: [
        { file: 'services/a/src/tokens.ts', line: 3, algorithms: ['HS256'], reason: 'JWT_ALG is HS256' },
        { file: 'services/a/src/tokens.ts', line: 99, algorithms: ['HS256'], reason: 'stale' },
      ],
    },
  });
  const out = json('src/detect/cli.ts', root, '--json');
  ok(out, 'check-output.schema.json', 'monorepo');
  const gate = out.gate as { declared: unknown[]; external: unknown[] };
  assert.ok(gate.declared.length === 1 && gate.external.length === 1, 'the case covers declared and external sites');
  assert.ok((out.cookies as unknown[]).length > 0 && (out.runtime as unknown[]).length > 0, 'the case covers cookies and runtime');
  ok(json('src/detect/cli.ts', root, '--json', '--package', 'services/a'), 'check-output.schema.json', 'one package');
});

test('the saved check output of the labelled repositories fits the schema', () => {
  const files = readdirSync('results/detect').filter((f) => f.endsWith('.json'));
  assert.equal(files.length, 7);
  for (const f of files) ok(JSON.parse(readFileSync(join('results/detect', f), 'utf8')), 'check-output.schema.json', f);
});

test('a written baseline fits its schema, and an older one without schemaVersion is still read', () => {
  const root = repo({ 'package.json': { name: 'x', dependencies: { jsonwebtoken: '^9.0.2' } }, 'src/a.ts': "import jwt from 'jsonwebtoken';\nexport const v = (t: string, k: string) => jwt.verify(t, k, { algorithms: ['HS256'] });\n" });
  const file = join(root, 'pq-baseline.json');
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--stage', 'accept-new', '--write-baseline', file], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  const written = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
  assert.equal(written.schemaVersion, 1);
  ok(written, 'pq-baseline.schema.json');
  delete written.schemaVersion;
  writeFileSync(file, JSON.stringify(written));
  assert.equal(spawnSync(process.execPath, ['src/detect/cli.ts', root, '--stage', 'accept-new', '--baseline', file]).status, 0);
  writeFileSync(file, JSON.stringify({ ...written, stage: 'later' }));
  const bad = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--stage', 'accept-new', '--baseline', file], { encoding: 'utf8' });
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /stage: "later" is not one of "accept-new", "emit-new", "reject-old"/);
});

// ---- project files ----
test('the documented examples of both project files fit their schemas', () => {
  const readme = readFileSync('docs/checker.md', 'utf8');
  const block = (after: string) => {
    const at = readme.indexOf(after);
    assert.ok(at >= 0, after);
    return JSON.parse(/```json\n([\s\S]*?)```/.exec(readme.slice(at))![1]!) as unknown;
  };
  ok(block('### Project file'), 'pq-migration.schema.json', 'docs/checker.md pq-migration.json');
  ok(block('## Several services together'), 'pq-fleet.schema.json', 'docs/checker.md pq-fleet.json');
});

test('a misspelt or mistyped setting stops check and fleet with exit code 2', () => {
  const cases: [object, RegExp][] = [
    [{ stages: 'accept-new' }, /unknown key "stages"; allowed: \$schema, stage, target, strict, allowUnjudged, baseline, external, internal, sites/],
    [{ strict: 'yes' }, /strict: must be a boolean, not "yes"/],
    [{ stage: 'accept' }, /stage: "accept" is not one of/],
    [{ target: 'ML-DSA-66' }, /target: "ML-DSA-66" is not one of/],
    [{ external: [{ name: 'Partner' }] }, /external\[0\]: "paths" is missing/],
    [{ internal: 'src/**' }, /internal: must be a list/],
  ];
  for (const [config, error] of cases) {
    const r = spawnSync(process.execPath, ['src/detect/cli.ts', repo({ 'pq-migration.json': config })], { encoding: 'utf8' });
    assert.equal(r.status, 2, JSON.stringify(config));
    assert.match(r.stderr, error);
  }
  const dir = repo({ 'pq-fleet.json': { issuer: 'a', verifier: ['b'] } });
  const f = spawnSync(process.execPath, ['src/fleet/cli.ts', '--config', join(dir, 'pq-fleet.json')], { encoding: 'utf8' });
  assert.equal(f.status, 2);
  assert.match(f.stderr, /unknown key "verifier"; allowed: \$schema, target, issuer, issuerUrl, verifiers/);
});

// ---- probe and fleet, against a stand-in issuer ----
async function issuer() {
  const key = (alg: string, kid: string) => {
    const { publicKey } = alg === 'RS256' ? generateKeyPairSync('rsa', { modulusLength: 2048 }) : generateKeyPairSync('ml-dsa-65');
    return { ...(publicKey.export({ format: 'jwk' }) as object), use: 'sig', alg, kid };
  };
  const keys = [key('RS256', 'rsa-1'), key('ML-DSA-65', 'pq-1')];
  const server = createServer((req, res) => {
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    res.setHeader('content-type', 'application/json');
    if (req.url === '/.well-known/openid-configuration') {
      res.end(JSON.stringify({ issuer: base, jwks_uri: `${base}/jwks`, id_token_signing_alg_values_supported: ['RS256'] }));
    } else {
      res.setHeader('cache-control', 'max-age=300');
      res.end(JSON.stringify({ keys }));
    }
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, server };
}
const runAsync = (...args: string[]) =>
  new Promise<string>((done) => {
    const p = spawn(process.execPath, args);
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    p.on('close', () => done(out));
  });

test('probe --json and fleet --json fit their schemas', async () => {
  const { url, server } = await issuer();
  try {
    const probed = JSON.parse(await runAsync('src/probe/cli.ts', url, '--json', '--expect', 'advertised')) as Record<string, unknown>;
    ok(probed, 'probe-output.schema.json', 'probe');
    assert.equal(probed.expectationMet, false);
    ok(JSON.parse(await runAsync('src/probe/cli.ts', `${url}/jwks`, '--jwks', '--json')), 'probe-output.schema.json', 'probe --jwks');
    const fleet = JSON.parse(
      await runAsync('src/fleet/cli.ts', '--json', '--issuer', 'fixtures/stages/accept-new', '--issuer-url', url, '--verifier', 'fixtures/stages/accept-new', '--verifier', 'fixtures/sample-app'),
    ) as Record<string, unknown>;
    ok(fleet, 'fleet-output.schema.json', 'fleet');
    // The live part is the probe result without the fields only probe itself adds.
    const live = loadSchema('probe-output.schema.json');
    const liveSchema: Schema = { ...live, required: live.required!.filter((k) => k !== 'schemaVersion') };
    assert.deepEqual(validate(fleet.live, liveSchema), []);
  } finally {
    server.close();
  }
});

// ---- rule ids ----
const CLASSES = new Set(['pq-ready', 'no-allowlist']);
function rulesIn(file: string): string[] {
  const ids = new Set<string>();
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    if (!/\brule: /.test(line)) continue;
    for (const m of line.matchAll(/'([a-z0-9]+(?:-[a-z0-9]+)+)'/g)) if (!CLASSES.has(m[1]!)) ids.add(m[1]!);
  }
  // Multi-line findings name the rule on its own line.
  return [...ids].sort();
}

test('docs/rules.md documents exactly the rule ids the code emits', () => {
  const emitted = new Set(['src/detect/cli.ts', 'src/detect/gate.ts', 'src/probe/assess.ts'].flatMap(rulesIn));
  const documented = new Set([...readFileSync('docs/rules.md', 'utf8').matchAll(/^#### `([a-z0-9-]+)`$/gm)].map((m) => m[1]!));
  assert.ok(emitted.size >= 40, `found only ${emitted.size} rule ids in the code`);
  assert.deepEqual([...emitted].filter((r) => !documented.has(r)), [], 'emitted but not documented');
  assert.deepEqual([...documented].filter((r) => !emitted.has(r)), [], 'documented but never emitted');
});
