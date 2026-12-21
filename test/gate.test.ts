// Stage gate: each fixture under fixtures/stages is a small project that is
// exactly at one stage. The gate must pass it at that stage and say why it
// fails at the others.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { evaluate, type GateInput, type SiteClass } from '../src/detect/gate.ts';
import type { Site } from '../src/detect/analyze.ts';

const run = (dir: string, ...args: string[]) => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', dir, '--json', ...args], { encoding: 'utf8' });
  return { code: r.status, gate: JSON.parse(r.stdout).gate as { passed: boolean; violations: { rule: string; invariant: string }[] } };
};
const rules = (g: { violations: { rule: string }[] }) => g.violations.map((v) => v.rule).sort();

const expected: [string, string, string[]][] = [
  ['accept-new', 'accept-new', []],
  ['accept-new', 'emit-new', ['signer-still-classical']],
  ['accept-new', 'reject-old', ['signer-still-classical', 'verifier-still-accepts-classical']],
  ['emit-new', 'accept-new', ['signs-before-stage']],
  ['emit-new', 'emit-new', []],
  ['emit-new', 'reject-old', ['verifier-still-accepts-classical']],
  ['reject-old', 'emit-new', []],
  ['reject-old', 'reject-old', []],
];
for (const [fixture, stage, want] of expected) {
  test(`project at ${fixture}, checked as ${stage}: ${want.length ? want.join(' + ') : 'pass'}`, () => {
    const { code, gate } = run(`fixtures/stages/${fixture}`, '--stage', stage);
    assert.deepEqual(rules(gate), want);
    assert.equal(gate.passed, want.length === 0);
    assert.equal(code, want.length === 0 ? 0 : 1);
  });
}

test('the unprepared sample app fails accept-new on libraries, runtime and allowlist', () => {
  const { code, gate } = run('fixtures/sample-app', '--stage', 'accept-new');
  assert.equal(code, 1);
  const r = new Set(rules(gate));
  assert.ok(r.has('verifier-cannot-accept-ml-dsa'));
  assert.ok(r.has('runtime-lacks-ml-dsa'));
  assert.ok(r.has('verifier-does-not-accept-target'));
});

test('an unreadable site of the project\'s own fails the gate; --allow-unjudged lets it through; --strict fails on anything not judged', () => {
  const site = (over: Partial<Site>): Site => ({
    file: 'a.ts', line: 1, library: 'jose', role: 'verify', api: 'jose.jwtVerify',
    algorithms: { kind: 'literal', values: ['RS256', 'ML-DSA-65'] }, key: 'jwks', ...over,
  });
  const input: GateInput = {
    stage: 'accept-new',
    target: 'ML-DSA-65',
    blockers: [],
    sites: [
      { site: site({}), cls: 'pq-ready' as SiteClass },
      { site: site({ line: 9, algorithms: { kind: 'unresolved', why: 'x' } }), cls: 'unresolved' as SiteClass },
    ],
  };
  const byDefault = evaluate(input);
  assert.equal(byDefault.passed, false);
  assert.deepEqual(byDefault.unverified.map((u) => [u.where, u.fails]), [['a.ts:9', true]]);
  assert.equal(evaluate(input, false, true).passed, true);
  assert.equal(evaluate(input, true).passed, false);
  assert.equal(evaluate(input, true, true).passed, false, '--strict wins');
  // Another party's unreadable site, a no-allowlist verifier before reject-old and inherited module
  // settings are not judged either, but fail only with --strict.
  const others: GateInput = {
    ...input,
    sites: [
      { site: site({}), cls: 'pq-ready' as SiteClass },
      { site: site({ line: 3, algorithms: { kind: 'unresolved', why: 'x' } }), cls: 'unresolved' as SiteClass, external: { name: 'Google', basis: 'issuer' } },
      { site: site({ line: 4, algorithms: { kind: 'absent' } }), cls: 'no-allowlist' as SiteClass },
      { site: site({ line: 5, library: '@nestjs/jwt', algorithms: { kind: 'inherited', from: 'JwtModule' } }), cls: 'inherited' as SiteClass },
    ],
    unread: [{ where: 'b.ts:1', reason: 'openid-client is not read' }],
  };
  const lenient = evaluate(others);
  assert.equal(lenient.passed, true);
  assert.equal(lenient.unverified.length, 3);
  assert.ok(lenient.unverified.every((u) => !u.fails));
  assert.equal(evaluate(others, true).passed, false);
});

test('HMAC-only projects are not subject to the gate', () => {
  const { code, gate } = run('fixtures/stages/hmac-only', '--stage', 'reject-old');
  assert.equal(code, 0);
  assert.equal(gate.passed, true);
  assert.equal((gate as { applicable?: boolean }).applicable, false);
});

test('a missing directory is a usage error, not a pass', () => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', 'fixtures/no-such-dir', '--stage', 'accept-new'], { encoding: 'utf8' });
  assert.equal(r.status, 2);
});

test('I3: a recorded baseline stops a rollback', () => {
  const file = join(mkdtempSync(join(tmpdir(), 'pqr-')), 'baseline.json');
  const first = run('fixtures/stages/emit-new', '--stage', 'emit-new', '--write-baseline', file);
  assert.equal(first.code, 0);
  assert.ok(existsSync(file));

  // Same code, declared stage moved back.
  const back = run('fixtures/stages/emit-new', '--stage', 'accept-new', '--baseline', file);
  assert.ok(rules(back.gate).includes('stage-regressed'));

  // Signer reverted to RS256 while claiming to still be at emit-new.
  const reverted = run('fixtures/stages/accept-new', '--stage', 'emit-new', '--baseline', file);
  assert.ok(rules(reverted.gate).includes('target-removed'));
  assert.equal(reverted.code, 1);

  // Moving forward is allowed.
  const forward = run('fixtures/stages/reject-old', '--stage', 'reject-old', '--baseline', file);
  assert.equal(forward.code, 0);
});

test('I3: a failing project does not overwrite the baseline', () => {
  const file = join(mkdtempSync(join(tmpdir(), 'pqr-')), 'baseline.json');
  const r = run('fixtures/stages/accept-new', '--stage', 'reject-old', '--write-baseline', file);
  assert.equal(r.code, 1);
  assert.equal(existsSync(file), false);
});
