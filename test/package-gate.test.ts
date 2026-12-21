// The stage gate per package: one repository, several services at different
// points of the migration. --package gates the named ones while the whole
// directory is still read.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

const verifier = (algs: string) => `import { jwtVerify, createRemoteJWKSet } from 'jose';
const jwks = createRemoteJWKSet(new URL('https://issuer.example/jwks'));
export const check = (t: string) => jwtVerify(t, jwks, { algorithms: [${algs}] });
`;
const HMAC = `import jwt from 'jsonwebtoken';
export const check = (t: string) => jwt.verify(t, process.env.SECRET!, { algorithms: ['HS256'] });
`;

function repo(extra: Record<string, string | object> = {}) {
  const files: Record<string, string | object> = {
    'package.json': { name: 'mono', private: true, workspaces: ['packages/*'] },
    // The versions are locked at the root only.
    'package-lock.json': {
      lockfileVersion: 3,
      packages: {
        'node_modules/jose': { version: '6.2.4' },
        'packages/legacy/node_modules/jose': { version: '5.10.0' },
        'node_modules/jsonwebtoken': { version: '9.0.3' },
      },
    },
    'packages/ready/package.json': { name: 'ready', dependencies: { jose: '^6.0.0' } },
    'packages/ready/src/verify.ts': verifier("'RS256', 'ML-DSA-65'"),
    'packages/behind/package.json': { name: 'behind', dependencies: { jose: '^6.0.0' } },
    'packages/behind/src/verify.ts': verifier("'RS256'"),
    'packages/legacy/package.json': { name: 'legacy', dependencies: { jose: '^5.9.0' } },
    'packages/legacy/src/verify.ts': verifier("'RS256', 'ML-DSA-65'"),
    'packages/internal/package.json': { name: 'internal', dependencies: { jsonwebtoken: '^9.0.0' } },
    'packages/internal/src/verify.ts': HMAC,
    ...extra,
  };
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-pkggate-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}

interface Out {
  gate: { passed: boolean; applicable: boolean; violations: { rule: string; where: string }[] };
  gateByPackage?: { package: string; applicable: boolean; passed: boolean; violations: number; unverified: number }[];
  gatePackages?: string[];
}
const run = (root: string, ...args: string[]) => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--stage', 'accept-new', ...args], { encoding: 'utf8' });
  return { code: r.status, out: r.stdout, err: r.stderr };
};
const json = (root: string, ...args: string[]) => {
  const r = run(root, '--json', ...args);
  return { code: r.code, ...(JSON.parse(r.out) as Out) };
};

test('the whole directory fails, and the breakdown says which packages hold it back', () => {
  const r = json(repo());
  assert.equal(r.code, 1);
  assert.deepEqual(
    r.gateByPackage!.map((p) => [p.package, !p.passed ? 'FAIL' : p.applicable ? 'PASS' : 'N/A', p.violations]),
    [
      ['packages/behind', 'FAIL', 1],
      ['packages/internal', 'N/A', 0],
      ['packages/legacy', 'FAIL', 1],
      ['packages/ready', 'PASS', 0],
    ],
  );
});

test('--package gates one package: the ready one passes although its neighbours do not', () => {
  const r = json(repo(), '--package', 'packages/ready');
  assert.equal(r.code, 0);
  assert.equal(r.gate.passed, true);
  assert.equal(r.gate.applicable, true);
  assert.deepEqual(r.gate.violations, []);
  assert.deepEqual(r.gatePackages, ['packages/ready']);
  assert.equal(r.gateByPackage, undefined);
});

test('--package still reads the lockfile at the root', () => {
  // Checked on its own directory the package only shows "^6.0.0", which does not settle it.
  const root = repo();
  const alone = spawnSync(process.execPath, ['src/detect/cli.ts', join(root, 'packages/ready'), '--json'], { encoding: 'utf8' });
  const lone = (JSON.parse(alone.stdout).findings as { rule: string; where: string }[]).find((f) => f.where.startsWith('jose'))!;
  assert.equal(lone.rule, 'verifier-untested');
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--json', '--package', 'packages/ready', '--stage', 'accept-new'], { encoding: 'utf8' });
  const whole = (JSON.parse(r.stdout).findings as { rule: string; where: string }[]).filter((f) => f.where.startsWith('jose'));
  assert.ok(whole.some((f) => f.rule === 'verifier-can-accept-ml-dsa' && f.where.includes('6.2.4')));
});

test('a library blocker counts only against the packages that hold that version', () => {
  const legacy = json(repo(), '--package', 'packages/legacy');
  assert.equal(legacy.code, 1);
  assert.deepEqual(legacy.gate.violations.map((v) => v.rule), ['verifier-cannot-accept-ml-dsa']);
  assert.match(legacy.gate.violations[0]!.where, /jose@5\.10\.0/);
  const behind = json(repo(), '--package', 'packages/behind');
  assert.equal(behind.code, 1);
  assert.deepEqual(behind.gate.violations.map((v) => v.rule), ['verifier-does-not-accept-target']);
});

test('--package may be given several times; the gate covers exactly those', () => {
  const r = json(repo(), '--package', 'packages/ready', '--package', 'packages/internal');
  assert.equal(r.code, 0);
  assert.deepEqual(r.gateByPackage!.map((p) => p.package), ['packages/internal', 'packages/ready']);
  assert.equal(json(repo(), '--package', 'packages/ready', '--package', 'packages/behind').code, 1);
});

test('an HMAC-only package is not applicable, whatever the others do', () => {
  const r = json(repo(), '--package', 'packages/internal');
  assert.equal(r.code, 0);
  assert.equal(r.gate.applicable, false);
});

test('a pinned old runtime fails every package: it is not tied to one', () => {
  const r = json(repo({ '.nvmrc': '22.11.0\n' }), '--package', 'packages/ready');
  assert.equal(r.code, 1);
  assert.deepEqual(r.gate.violations.map((v) => v.rule), ['runtime-lacks-ml-dsa']);
});

test('an unknown package path is a usage error (exit 2); path spelling is forgiven', () => {
  const root = repo();
  const bad = run(root, '--package', 'packages/nope');
  assert.equal(bad.code, 2);
  assert.match(bad.err, /no package\.json at that path/);
  assert.equal(run(root, '--package', './packages/ready/').code, 0);
  assert.equal(run(root, '--package', 'packages\\ready').code, 0);
});

test('the text report names the package and lists the breakdown', () => {
  const root = repo();
  assert.match(run(root, '--package', 'packages/ready').out, /STAGE GATE  accept-new, target ML-DSA-65, package packages\/ready: PASS/);
  const whole = run(root).out;
  assert.match(whole, /By package \(4\):/);
  assert.match(whole, /packages\/legacy  FAIL  \(1 violation\)/);
  assert.match(whole, /packages\/internal  NOT APPLICABLE/);
});

test('--write-baseline with --package records only that package', () => {
  const root = repo();
  const file = join(root, 'baseline.json');
  assert.equal(run(root, '--package', 'packages/ready', '--write-baseline', file).code, 0);
  assert.ok(existsSync(file));
  const sites = JSON.parse(readFileSync(file, 'utf8')).sites as { file: string }[];
  assert.deepEqual(sites.map((s) => s.file), ['packages/ready/src/verify.ts']);
});

test('a single-package project reports no breakdown', () => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', 'fixtures/stages/accept-new', '--stage', 'accept-new', '--json'], { encoding: 'utf8' });
  assert.equal(JSON.parse(r.stdout).gateByPackage, undefined);
});
