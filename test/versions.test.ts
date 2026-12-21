// "jose v6" is not enough: ML-DSA arrived in 6.1.0 (results/jose-versions.*).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compareVersions } from '../src/detect/capabilities.ts';

function joseProject(installed: string | undefined, declared: string) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-josev-'));
  mkdirSync(join(root, 'src'));
  writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'api', dependencies: { jose: declared } }));
  writeFileSync(
    join(root, 'src', 'verify.ts'),
    `import { jwtVerify, createRemoteJWKSet } from 'jose';
const jwks = createRemoteJWKSet(new URL('https://issuer.example/jwks'));
export const check = (t: string) => jwtVerify(t, jwks, { algorithms: ['RS256'] });
`,
  );
  if (installed) {
    mkdirSync(join(root, 'node_modules', 'jose'), { recursive: true });
    writeFileSync(join(root, 'node_modules', 'jose', 'package.json'), JSON.stringify({ name: 'jose', version: installed }));
  }
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--json'], { encoding: 'utf8' });
  const findings = JSON.parse(r.stdout).findings as { rule: string; level: string; where: string }[];
  return findings.find((f) => f.where.startsWith('jose'))!;
}

test('jose 6.0.x is a blocker even though it is "v6"', () => {
  for (const v of ['6.0.0', '6.0.13']) {
    const f = joseProject(v, '^6.0.0');
    assert.equal(f.rule, 'verifier-cannot-accept-ml-dsa', v);
    assert.equal(f.level, 'blocker', v);
  }
});

test('jose 6.1.0 and later can verify; v5 cannot', () => {
  assert.equal(joseProject('6.1.0', '^6.0.0').rule, 'verifier-can-accept-ml-dsa');
  assert.equal(joseProject('6.3.1', '^6.0.0').rule, 'verifier-can-accept-ml-dsa');
  assert.equal(joseProject('5.10.0', '^5.0.0').rule, 'verifier-cannot-accept-ml-dsa');
});

test('a declared range starting at 6.0 does not settle it', () => {
  assert.equal(joseProject(undefined, '^6.0.0').rule, 'verifier-untested');
  assert.equal(joseProject(undefined, '^6.1.0').rule, 'verifier-can-accept-ml-dsa');
});

test('compareVersions orders x.y.z numerically', () => {
  assert.equal(compareVersions('6.0.13', '6.1.0'), -1);
  assert.equal(compareVersions('6.10.0', '6.9.9'), 1);
  assert.equal(compareVersions('^9.5.0', '9.5.0'), 0);
  assert.equal(compareVersions('latest', '9.5.0'), undefined);
});
