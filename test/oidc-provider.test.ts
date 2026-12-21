// An issuer built on oidc-provider: the enabled set and the default signing
// algorithm are read from "new Provider(issuer, configuration)".
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeFile } from '../src/detect/analyze.ts';

const src = (config: string, before = '') => `import Provider from 'oidc-provider';
${before}
export const oidc = new Provider('https://issuer.example', ${config});
`;
const read = (config: string, before = '') => {
  const { sites } = analyzeFile('src/oidc.ts', src(config, before));
  const by = (role: string) => sites.find((s) => s.role === role)!.algorithms;
  return { count: sites.length, issue: by('issue'), sign: by('sign') };
};
const DEFAULTS = ['RS256', 'PS256', 'ES256', 'Ed25519', 'EdDSA'];

test('default settings: the library default set, signing with RS256', () => {
  const r = read(`{ clients: [] }`);
  assert.equal(r.count, 2);
  assert.deepEqual(r.issue, { kind: 'literal', values: DEFAULTS });
  assert.deepEqual(r.sign, { kind: 'literal', values: ['RS256'] });
});

test('ML-DSA enabled but not the default: allowed, still signing RS256', () => {
  const r = read(`{ enabledJWA: { idTokenSigningAlgValues: ['RS256', 'ML-DSA-65'] } }`);
  assert.deepEqual(r.issue, { kind: 'literal', values: ['RS256', 'ML-DSA-65'] });
  assert.deepEqual(r.sign, { kind: 'literal', values: ['RS256'] });
});

test('clientDefaults sets the algorithm the issuer signs with', () => {
  const r = read(`{ enabledJWA: { idTokenSigningAlgValues: ['ML-DSA-65'] }, clientDefaults: { id_token_signed_response_alg: 'ML-DSA-65' } }`);
  assert.deepEqual(r.sign, { kind: 'literal', values: ['ML-DSA-65'] });
});

test('a frozen constant list is read through Object.freeze and a spread', () => {
  const r = read(
    `{ enabledJWA: { idTokenSigningAlgValues: [...supported] } }`,
    `const supported = Object.freeze(['RS256', 'ES256'] as const);`,
  );
  assert.deepEqual(r.issue, { kind: 'literal', values: ['RS256', 'ES256'] });
});

test('configuration that is not in the file is reported as unreadable, not as the default', () => {
  assert.equal(read(`config`).issue.kind, 'unresolved');
  assert.equal(read(`{ ...base }`).issue.kind, 'unresolved');
  assert.equal(read(`{ clientDefaults: { id_token_signed_response_alg: env.alg } }`).sign.kind, 'unresolved');
  assert.equal(read(`{ clientDefaults: { ...shared } }`).sign.kind, 'unresolved');
});

// ---- stage gate ----
function project(config: string) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-oidc-'));
  mkdirSync(join(root, 'src'));
  writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'issuer', dependencies: { 'oidc-provider': '9.16.1' } }));
  writeFileSync(join(root, '.nvmrc'), '24.20.0\n');
  writeFileSync(join(root, 'src', 'oidc.ts'), src(config));
  return root;
}
const gate = (config: string, stage: string) => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', project(config), '--json', '--stage', stage], { encoding: 'utf8' });
  const g = JSON.parse(r.stdout).gate as { passed: boolean; violations: { rule: string }[] };
  return { passed: g.passed, rules: g.violations.map((v) => v.rule).sort() };
};
const ENABLED = `{ enabledJWA: { idTokenSigningAlgValues: ['RS256', 'ML-DSA-65'] } }`;
const SWITCHED = `{ enabledJWA: { idTokenSigningAlgValues: ['RS256', 'ML-DSA-65'] }, clientDefaults: { id_token_signed_response_alg: 'ML-DSA-65' } }`;
const ONLY_NEW = `{ enabledJWA: { idTokenSigningAlgValues: ['ML-DSA-65'] }, clientDefaults: { id_token_signed_response_alg: 'ML-DSA-65' } }`;

test('gate: enabling ML-DSA ahead of time is allowed at accept-new', () => {
  assert.deepEqual(gate(ENABLED, 'accept-new'), { passed: true, rules: [] });
});

test('gate: at emit-new a default issuer can neither sign with nor offer the target', () => {
  assert.deepEqual(gate(`{ clients: [] }`, 'emit-new').rules, ['issuer-cannot-sign-target', 'signer-still-classical']);
  assert.deepEqual(gate(ENABLED, 'emit-new').rules, ['signer-still-classical']);
});

test('gate: switching the default before emit-new is caught', () => {
  assert.deepEqual(gate(SWITCHED, 'accept-new').rules, ['signs-before-stage']);
  assert.deepEqual(gate(SWITCHED, 'emit-new'), { passed: true, rules: [] });
});

test('gate: reject-old needs the classical algorithms gone from the enabled set', () => {
  assert.deepEqual(gate(SWITCHED, 'reject-old').rules, ['issuer-still-offers-classical']);
  assert.deepEqual(gate(ONLY_NEW, 'reject-old'), { passed: true, rules: [] });
});

// ---- together with verifying services ----
test('fleet: an oidc-provider issuer is read, and moves the group to emit-new once it switches', () => {
  const fleet = (config: string) => {
    const r = spawnSync(process.execPath, ['src/fleet/cli.ts', '--json', '--issuer', project(config), '--verifier', 'fixtures/stages/accept-new'], { encoding: 'utf8' });
    return (JSON.parse(r.stdout) as { reached: string }).reached;
  };
  assert.equal(fleet(`{ clients: [] }`), 'accept-new');
  assert.equal(fleet(SWITCHED), 'emit-new');
});

// ---- which versions can do it ----
// Measured: 9.5.0 and 9.16.1 issue ML-DSA tokens; the source of 9.4.2 has no ML-DSA.
function versioned(installed: string | undefined, declared: string) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-oidcv-'));
  mkdirSync(join(root, 'src'));
  writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'issuer', dependencies: { 'oidc-provider': declared } }));
  writeFileSync(join(root, 'src', 'oidc.ts'), src(`{ clients: [] }`));
  if (installed) {
    mkdirSync(join(root, 'node_modules', 'oidc-provider'), { recursive: true });
    writeFileSync(join(root, 'node_modules', 'oidc-provider', 'package.json'), JSON.stringify({ name: 'oidc-provider', version: installed }));
  }
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--json'], { encoding: 'utf8' });
  const findings = JSON.parse(r.stdout).findings as { rule: string; where: string }[];
  return findings.find((f) => f.where.startsWith('oidc-provider'))!.rule;
}

test('oidc-provider below 9.5.0 cannot issue ML-DSA; 9.5.0 and later can', () => {
  assert.equal(versioned('9.4.2', '^9.0.0'), 'verifier-cannot-accept-ml-dsa');
  assert.equal(versioned('9.5.0', '^9.0.0'), 'verifier-can-accept-ml-dsa');
  assert.equal(versioned('9.16.1', '^9.0.0'), 'verifier-can-accept-ml-dsa');
});

test('a declared range starting below 9.5.0 is not a "no": what is installed may be newer', () => {
  assert.equal(versioned(undefined, '^9.0.0'), 'verifier-untested');
  assert.equal(versioned(undefined, '^9.6.0'), 'verifier-can-accept-ml-dsa');
});
