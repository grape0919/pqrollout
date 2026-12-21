// Probe: what a running issuer publishes. The integration tests start the real
// oidc-provider locally, so the mismatch it produces by default is reproduced
// rather than imitated.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { assess, type Jwk } from '../src/probe/assess.ts';

const rsa: Jwk = { kty: 'RSA', kid: 'rsa-1', alg: 'RS256', use: 'sig' };
const akp: Jwk = { kty: 'AKP', kid: 'pq-1', alg: 'ML-DSA-65', use: 'sig' };
const rules = (r: { findings: { rule: string }[] }) => r.findings.map((f) => f.rule);
const base = { target: 'ML-DSA-65', jwksMaxAge: 600 };

test('classical only', () => {
  const r = assess({ ...base, advertised: ['RS256'], keys: [rsa] });
  assert.equal(r.state, 'classical only');
  assert.deepEqual(rules(r), []);
});

test('target key published but not advertised is a problem', () => {
  const r = assess({ ...base, advertised: ['RS256'], keys: [rsa, akp] });
  assert.equal(r.state, 'target key published');
  assert.ok(rules(r).includes('published-not-advertised'));
});

test('published and advertised', () => {
  const r = assess({ ...base, advertised: ['RS256', 'ML-DSA-65'], keys: [rsa, akp] });
  assert.equal(r.state, 'target key published and advertised');
  assert.equal(r.findings.filter((f) => f.level === 'problem').length, 0);
});

test('advertised with no key is a problem', () => {
  const r = assess({ ...base, advertised: ['RS256', 'ML-DSA-65'], keys: [rsa] });
  assert.ok(rules(r).includes('advertised-not-published'));
});

test('target only, once the classical key is withdrawn', () => {
  assert.equal(assess({ ...base, advertised: ['ML-DSA-65'], keys: [akp] }).state, 'target only');
});

test('an AKP key without alg is a problem; another parameter set is noted', () => {
  const r = assess({ ...base, keys: [rsa, { kty: 'AKP', kid: 'x' }, { kty: 'AKP', kid: 'y', alg: 'ML-DSA-87' }] });
  assert.ok(rules(r).includes('akp-key-without-alg'));
  assert.ok(rules(r).includes('other-pq-key'));
  assert.equal(r.state, 'classical only');
});

test('encryption keys are not counted as signing keys', () => {
  const r = assess({ ...base, keys: [rsa, { kty: 'RSA', kid: 'enc-1', use: 'enc' }] });
  assert.equal(r.signingKeys.length, 1);
});

test('a JWKS with no stated cache lifetime is noted', () => {
  assert.ok(rules(assess({ target: 'ML-DSA-65', keys: [rsa] })).includes('jwks-cache-unstated'));
});

// ---- against a real oidc-provider on localhost ----
const run = (...args: string[]) =>
  new Promise<{ code: number | null; out: string }>((done) => {
    const p = spawn(process.execPath, ['src/probe/cli.ts', ...args]);
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    p.on('close', (code) => done({ code, out }));
  });

async function provider(enable: boolean): Promise<{ issuer: string; server: Server }> {
  const jwk = (k: 'rsa' | 'ml-dsa-65', extra: object) => {
    const { privateKey } = k === 'rsa' ? generateKeyPairSync('rsa', { modulusLength: 2048 }) : generateKeyPairSync('ml-dsa-65');
    return { ...(privateKey.export({ format: 'jwk' }) as object), use: 'sig', ...extra };
  };
  const server = createServer();
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  // @ts-expect-error oidc-provider ships no type declarations
  const { default: Provider } = (await import('oidc-provider')) as { default: any };
  const warn = console.warn;
  console.warn = () => {};
  const p = new Provider(issuer, {
    jwks: { keys: [jwk('rsa', { kid: 'rsa-1', alg: 'RS256' }), jwk('ml-dsa-65', { kid: 'pq-1', alg: 'ML-DSA-65' })] },
    clients: [],
    ...(enable ? { enabledJWA: { idTokenSigningAlgValues: ['RS256', 'ML-DSA-65'] } } : {}),
  });
  console.warn = warn;
  server.on('request', p.callback());
  return { issuer, server };
}

test('oidc-provider with default settings: key published, not advertised', async () => {
  const { issuer, server } = await provider(false);
  try {
    const r = await run(issuer, '--json', '--expect', 'advertised');
    const j = JSON.parse(r.out);
    assert.equal(j.state, 'target key published');
    assert.ok(j.findings.some((f: { rule: string }) => f.rule === 'published-not-advertised'));
    assert.equal(r.code, 1);
  } finally {
    server.close();
  }
});

test('oidc-provider with ML-DSA enabled: published and advertised', async () => {
  const { issuer, server } = await provider(true);
  try {
    const r = await run(issuer, '--json', '--expect', 'advertised');
    assert.equal(JSON.parse(r.out).state, 'target key published and advertised');
    assert.equal(r.code, 0);
    const direct = await run(`${issuer}/jwks`, '--jwks', '--json');
    assert.equal(JSON.parse(direct.out).publishesTarget, true);
  } finally {
    server.close();
  }
});

test('an unreachable issuer is an error, not a result', async () => {
  const r = await run('http://127.0.0.1:9', '--json');
  assert.equal(r.code, 2);
});
