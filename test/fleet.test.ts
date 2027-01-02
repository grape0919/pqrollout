// One issuer and several verifying services, judged together.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const F = 'fixtures/stages';
const fleet = (issuer: string, verifiers: string[], ...extra: string[]) => {
  const r = spawnSync(
    process.execPath,
    ['src/fleet/cli.ts', '--json', '--issuer', issuer, ...verifiers.flatMap((v) => ['--verifier', v]), ...extra],
    { encoding: 'utf8' },
  );
  return { code: r.status, ...(JSON.parse(r.stdout) as { reached: string; broken: string[]; next: string; passed: boolean }) };
};

test('one unprepared verifier holds the whole group before accept-new', () => {
  const r = fleet(`${F}/accept-new`, [`${F}/accept-new`, 'fixtures/sample-app']);
  assert.equal(r.reached, 'not started');
  assert.deepEqual(r.broken, []);
  assert.match(r.next, /sample-app/);
  assert.equal(r.code, 0); // nothing is broken and no stage was required
});

test('requiring a stage the group has not reached fails', () => {
  const r = fleet(`${F}/accept-new`, [`${F}/accept-new`, 'fixtures/sample-app'], '--stage', 'accept-new');
  assert.equal(r.code, 1);
});

test('every verifier ready: the issuer may switch', () => {
  const r = fleet(`${F}/accept-new`, [`${F}/accept-new`, `${F}/emit-new`], '--stage', 'accept-new');
  assert.equal(r.reached, 'accept-new');
  assert.equal(r.code, 0);
  assert.match(r.next, /can switch/);
});

test('BROKEN: the issuer switched while a verifier cannot accept the new algorithm', () => {
  const r = fleet(`${F}/emit-new`, [`${F}/accept-new`, 'fixtures/sample-app']);
  assert.equal(r.broken.length, 1);
  assert.match(r.broken[0]!, /sample-app cannot accept/);
  assert.equal(r.code, 1); // a broken state fails even with no required stage
});

test('BROKEN: a verifier dropped the classical algorithm before the issuer switched', () => {
  const r = fleet(`${F}/accept-new`, [`${F}/reject-old`]);
  assert.equal(r.broken.length, 1);
  assert.match(r.broken[0]!, /accepts only ML-DSA-65/);
  assert.equal(r.code, 1);
});

test('issuer switched, verifiers still accept both: group is at emit-new', () => {
  const r = fleet(`${F}/emit-new`, [`${F}/accept-new`, `${F}/accept-new`]);
  assert.equal(r.reached, 'emit-new');
  assert.deepEqual(r.broken, []);
});

test('everything moved: reject-old', () => {
  const r = fleet(`${F}/reject-old`, [`${F}/reject-old`], '--stage', 'reject-old');
  assert.equal(r.reached, 'reject-old');
  assert.equal(r.code, 0);
});

test('services can be listed in pq-fleet.json', () => {
  const file = join(mkdtempSync(join(tmpdir(), 'pqr-')), 'pq-fleet.json');
  writeFileSync(file, JSON.stringify({ issuer: resolve(`${F}/emit-new`), verifiers: [resolve(`${F}/accept-new`)] }));
  const r = spawnSync(process.execPath, ['src/fleet/cli.ts', '--json', '--config', file], { encoding: 'utf8' });
  assert.equal(JSON.parse(r.stdout).reached, 'emit-new');
});

test('a verifier with an unreadable site of its own is not counted as ready, unless --allow-unjudged', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pqr-unjudged-'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'orders', dependencies: { jose: '^6.1.0' } }));
  writeFileSync(join(dir, 'verify.ts'), "import { jwtVerify } from 'jose';\nexport const v = (t: string, k: CryptoKey, algorithms: string[]) => jwtVerify(t, k, { algorithms });\n");
  const r = spawnSync(process.execPath, ['src/fleet/cli.ts', '--json', '--issuer', `${F}/accept-new`, '--verifier', `${F}/accept-new`, '--verifier', dir], { encoding: 'utf8' });
  const out = JSON.parse(r.stdout) as { reached: string; members: { dir: string; unjudgedFailing: number }[] };
  assert.equal(out.reached, 'not started');
  assert.equal(out.members.find((m) => m.dir === dir)?.unjudgedFailing, 1);
  const lenient = fleet(`${F}/accept-new`, [`${F}/accept-new`, dir], '--allow-unjudged');
  assert.equal(lenient.reached, 'accept-new');
});

// A service named as a verifier in which no verifier was found used to count as ready.
const service = (files: Record<string, string>, dependencies: Record<string, string> = {}) => {
  const dir = mkdtempSync(join(tmpdir(), 'pqr-notfound-'));
  if (Object.keys(dependencies).length) writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'orders', engines: { node: '>=24.7' }, dependencies }));
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  return dir;
};
const SIGNER = "import { SignJWT } from 'jose';\nexport const s = (k: CryptoKey) => new SignJWT({}).setProtectedHeader({ alg: 'ES256' }).sign(k);\n";
const NOT_FOUND: [string, () => string, RegExp][] = [
  ['a service in another language', () => service({ 'a.py': "import jwt\njwt.decode(t, k, algorithms=['RS256'])\n" }), /no JavaScript or TypeScript file/],
  ['a service with no JWT code', () => service({ 'a.ts': 'export const a = 1;\n' }, { express: '5' }), /no code that verifies a JWT/],
  ['a service that only signs', () => service({ 'a.ts': SIGNER }, { jose: '^6.1.0' }), /no code that verifies a JWT/],
  ['a library whose calls are not read', () => service({ 'a.ts': "import { jwt } from '@elysiajs/jwt';\nexport const p = jwt({ secret: publicKey, alg: 'RS256' });\n" }, { '@elysiajs/jwt': '^1.0.0' }), /could not be read .*@elysiajs\/jwt/],
  ['a verifier of another party only', () => service({ 'a.ts': "import { jwtVerify, createRemoteJWKSet } from 'jose';\nconst J = createRemoteJWKSet(new URL('https://www.googleapis.com/oauth2/v3/certs'));\nexport const v = (t: string) => jwtVerify(t, J, { issuer: 'https://accounts.google.com', algorithms: ['RS256'] });\n" }, { jose: '^6.1.0' }), /another party \(Google\)/],
  ['an HMAC-only service', () => `${F}/hmac-only`, /only shared-secret/],
];
for (const [name, make, why] of NOT_FOUND) {
  test(`${name}, named as a verifier, does not count as ready`, () => {
    const dir = make();
    const r = fleet(`${F}/accept-new`, [`${F}/accept-new`, dir], '--stage', 'accept-new') as ReturnType<typeof fleet> & { members: { dir: string; verifierNotFound?: string }[] };
    assert.equal(r.reached, 'not started');
    assert.equal(r.code, 1);
    assert.match(r.members.find((m) => m.dir === dir)!.verifierNotFound!, why);
    assert.equal(r.members.filter((m) => m.verifierNotFound).length, 1);
    const lenient = fleet(`${F}/accept-new`, [`${F}/accept-new`, dir], '--stage', 'accept-new', '--allow-unjudged');
    assert.equal(lenient.code, 0);
    assert.doesNotMatch(lenient.next, /^Every verifier accepts/);
    assert.match(lenient.next, /nothing is known about/);
  });
}

test('missing arguments are a usage error', () => {
  const r = spawnSync(process.execPath, ['src/fleet/cli.ts', '--issuer', `${F}/emit-new`], { encoding: 'utf8' });
  assert.equal(r.status, 2);
});

// ---- with a running issuer (real oidc-provider on localhost) ----
import { spawn } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

async function runningIssuer(keys: ('rsa' | 'ml-dsa-65')[]): Promise<{ url: string; server: Server }> {
  const jwk = (k: 'rsa' | 'ml-dsa-65') => {
    const { privateKey } = k === 'rsa' ? generateKeyPairSync('rsa', { modulusLength: 2048 }) : generateKeyPairSync('ml-dsa-65');
    return { ...(privateKey.export({ format: 'jwk' }) as object), use: 'sig', kid: k, alg: k === 'rsa' ? 'RS256' : 'ML-DSA-65' };
  };
  const server = createServer();
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  // @ts-expect-error oidc-provider ships no type declarations
  const { default: Provider } = (await import('oidc-provider')) as { default: any };
  const warn = console.warn;
  console.warn = () => {};
  const p = new Provider(url, {
    jwks: { keys: keys.map(jwk) },
    clients: [],
    enabledJWA: { idTokenSigningAlgValues: keys.map((k) => (k === 'rsa' ? 'RS256' : 'ML-DSA-65')) },
  });
  console.warn = warn;
  server.on('request', p.callback());
  return { url, server };
}
// spawnSync would block the event loop the local issuer runs on.
const fleetAsync = (...args: string[]) =>
  new Promise<{ code: number | null; reached: string; broken: string[]; drift: string[]; next: string }>((done) => {
    const p = spawn(process.execPath, ['src/fleet/cli.ts', '--json', ...args]);
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    p.on('close', (code) => done({ code, ...JSON.parse(out) }));
  });

test('running issuer only, classical keys: verifiers ready, told to publish the key first', async () => {
  const { url, server } = await runningIssuer(['rsa']);
  try {
    const r = await fleetAsync('--issuer-url', url, '--verifier', `${F}/accept-new`);
    assert.equal(r.reached, 'accept-new');
    assert.match(r.next, /does not publish a ML-DSA-65 key yet/);
    assert.equal(r.code, 0);
  } finally {
    server.close();
  }
});

test('MISMATCH: code signs with the target but the running issuer has not published the key', async () => {
  const { url, server } = await runningIssuer(['rsa']);
  try {
    const r = await fleetAsync('--issuer', `${F}/emit-new`, '--issuer-url', url, '--verifier', `${F}/accept-new`);
    assert.equal(r.drift.length, 1);
    assert.equal(r.reached, 'accept-new'); // the code alone would have said emit-new
    assert.equal(r.code, 1);
  } finally {
    server.close();
  }
});

test('running issuer publishes both keys and the code signs with the target: emit-new', async () => {
  const { url, server } = await runningIssuer(['rsa', 'ml-dsa-65']);
  try {
    const r = await fleetAsync('--issuer', `${F}/emit-new`, '--issuer-url', url, '--verifier', `${F}/accept-new`);
    assert.deepEqual(r.drift, []);
    assert.equal(r.reached, 'emit-new');
    assert.equal(r.code, 0);
  } finally {
    server.close();
  }
});

test('BROKEN: the running issuer publishes only the target key while a verifier cannot accept it', async () => {
  const { url, server } = await runningIssuer(['ml-dsa-65']);
  try {
    const r = await fleetAsync('--issuer-url', url, '--verifier', 'fixtures/sample-app');
    assert.equal(r.broken.length, 1);
    assert.equal(r.code, 1);
  } finally {
    server.close();
  }
});
