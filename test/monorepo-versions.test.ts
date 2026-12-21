// One repository, several packages, different versions of the same library.
// The version has to be resolved per package: a repository-wide answer can
// hide the one package that cannot accept ML-DSA.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { declaredLibraries, resolveVersion } from '../src/detect/project.ts';

const VERIFY = `import { jwtVerify, createRemoteJWKSet } from 'jose';
const jwks = createRemoteJWKSet(new URL('https://issuer.example/jwks'));
export const check = (t: string) => jwtVerify(t, jwks, { algorithms: ['RS256'] });
`;

function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-mono-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
const resolveIn = (root: string, pkg: string, name = 'jose') => {
  const packageJsons = ['', 'packages/api', 'packages/web'].map((d) => join(root, d, 'package.json'));
  return resolveVersion(root, declaredLibraries(root, packageJsons), pkg, name);
};
const check = (root: string, ...args: string[]) => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--json', ...args], { encoding: 'utf8' });
  return { code: r.status, ...(JSON.parse(r.stdout) as { findings: { rule: string; level: string; where: string }[]; versions: { name: string; version: string; packages: string[] }[] }) };
};

const TWO_PACKAGES = {
  'package.json': { name: 'mono', private: true, workspaces: ['packages/*'] },
  'packages/api/package.json': { name: 'api', dependencies: { jose: '^5.9.0' } },
  'packages/api/src/verify.ts': VERIFY,
  'packages/web/package.json': { name: 'web', dependencies: { jose: '^6.2.0' } },
  'packages/web/src/verify.ts': VERIFY,
};

test('npm workspaces: the nested version belongs to its package, the hoisted one to the rest', () => {
  const root = repo({
    ...TWO_PACKAGES,
    'package-lock.json': {
      lockfileVersion: 3,
      packages: {
        'node_modules/jose': { version: '6.2.4' },
        'packages/api/node_modules/jose': { version: '5.10.0' },
      },
    },
  });
  assert.deepEqual(resolveIn(root, 'packages/api'), { name: 'jose', version: '5.10.0', source: 'lockfile', major: 5 });
  assert.equal(resolveIn(root, 'packages/web')?.version, '6.2.4');
});

test('the package on the old version is reported as a blocker, and named', () => {
  const root = repo({
    ...TWO_PACKAGES,
    'package-lock.json': {
      lockfileVersion: 3,
      packages: { 'node_modules/jose': { version: '6.2.4' }, 'packages/api/node_modules/jose': { version: '5.10.0' } },
    },
  });
  const { findings, versions } = check(root);
  const jose = findings.filter((f) => f.where.startsWith('jose@'));
  assert.equal(jose.length, 2);
  const old = jose.find((f) => f.where.includes('5.10.0'))!;
  assert.equal(old.rule, 'verifier-cannot-accept-ml-dsa');
  assert.equal(old.level, 'blocker');
  assert.match(old.where, /in packages\/api$/);
  assert.equal(jose.find((f) => f.where.includes('6.2.4'))!.rule, 'verifier-can-accept-ml-dsa');
  assert.deepEqual(versions.map((v) => [v.version, v.packages]), [['5.10.0', ['packages/api']], ['6.2.4', ['packages/web']]]);
});

test('the gate fails on the old package whichever package.json is read first', () => {
  // Same layout with the names swapped, so directory order cannot hide the old one.
  const root = repo({
    'package.json': { name: 'mono', private: true },
    'packages/api/package.json': { name: 'api', dependencies: { jose: '^6.2.0' } },
    'packages/api/src/verify.ts': VERIFY.replace("['RS256']", "['RS256', 'ML-DSA-65']"),
    'packages/web/package.json': { name: 'web', dependencies: { jose: '^5.9.0' } },
    'packages/web/src/verify.ts': VERIFY.replace("['RS256']", "['RS256', 'ML-DSA-65']"),
  });
  const r = check(root, '--stage', 'accept-new');
  assert.equal(r.code, 1);
  assert.ok(r.findings.some((f) => f.rule === 'verifier-cannot-accept-ml-dsa' && /in packages\/web$/.test(f.where)));
});

test('packages that agree get one finding without a package list', () => {
  const root = repo({
    ...TWO_PACKAGES,
    'packages/api/package.json': { name: 'api', dependencies: { jose: '^6.2.0' } },
    'package-lock.json': { lockfileVersion: 3, packages: { 'node_modules/jose': { version: '6.2.4' } } },
  });
  const jose = check(root).findings.filter((f) => f.where.startsWith('jose'));
  assert.deepEqual(jose.map((f) => f.where), ['jose@6.2.4 (lockfile)']);
});

test('a dependency declared only at the root still gives the packages a version', () => {
  const root = repo({
    'package.json': { name: 'mono', private: true, dependencies: { jose: '^6.2.0' } },
    'packages/api/package.json': { name: 'api' },
    'packages/api/src/verify.ts': VERIFY,
  });
  assert.deepEqual(resolveIn(root, 'packages/api'), { name: 'jose', version: '6.2.0', source: 'declared range', major: 6 });
});

test("a package's own lockfile wins over the root's", () => {
  const root = repo({
    ...TWO_PACKAGES,
    'package-lock.json': { lockfileVersion: 3, packages: { 'node_modules/jose': { version: '6.2.4' } } },
    'packages/api/package-lock.json': { lockfileVersion: 3, packages: { 'node_modules/jose': { version: '5.9.6' } } },
  });
  assert.equal(resolveIn(root, 'packages/api')?.version, '5.9.6');
  assert.equal(resolveIn(root, 'packages/web')?.version, '6.2.4');
});

test('yarn.lock: the entry is chosen by the range the package declares', () => {
  const classic = `# yarn lockfile v1\n\n\njose@^5.9.0:\n  version "5.10.0"\n  resolved "https://example/jose-5.10.0.tgz"\n\njose@^6.2.0:\n  version "6.2.4"\n  resolved "https://example/jose-6.2.4.tgz"\n`;
  const berry = `__metadata:\n  version: 8\n\n"jose@npm:^5.9.0":\n  version: 5.10.0\n  resolution: "jose@npm:5.10.0"\n\n"jose@npm:^6.2.0, jose@npm:^6.1.0":\n  version: 6.2.4\n  resolution: "jose@npm:6.2.4"\n`;
  for (const lock of [classic, berry, classic.replaceAll('\n', '\r\n')]) {
    const root = repo({ ...TWO_PACKAGES, 'yarn.lock': lock });
    assert.equal(resolveIn(root, 'packages/api')?.version, '5.10.0');
    assert.equal(resolveIn(root, 'packages/web')?.version, '6.2.4');
  }
});

test('pnpm-lock.yaml: the version is read from the package\'s own importer block', () => {
  const lock = `lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  packages/api:\n    dependencies:\n      jose:\n        specifier: ^5.9.0\n        version: 5.10.0\n\n  packages/web:\n    dependencies:\n      jose:\n        specifier: ^6.2.0\n        version: 6.2.4\n\npackages:\n\n  jose@5.10.0:\n    resolution: {integrity: sha512-x}\n\n  jose@6.2.4:\n    resolution: {integrity: sha512-y}\n`;
  const root = repo({ ...TWO_PACKAGES, 'pnpm-lock.yaml': lock });
  assert.equal(resolveIn(root, 'packages/api')?.version, '5.10.0');
  assert.equal(resolveIn(root, 'packages/web')?.version, '6.2.4');
});

test('a lockfile with two versions and nothing to choose by falls back to the declared range', () => {
  // No importers section, so the lockfile cannot say which version this package gets.
  const lock = `lockfileVersion: '9.0'\n\npackages:\n\n  jose@5.10.0:\n    resolution: {integrity: sha512-x}\n\n  jose@6.2.4:\n    resolution: {integrity: sha512-y}\n`;
  const root = repo({ ...TWO_PACKAGES, 'pnpm-lock.yaml': lock });
  assert.deepEqual(resolveIn(root, 'packages/api'), { name: 'jose', version: '5.9.0', source: 'declared range', major: 5 });
});

test('a scoped package with the same last name is not mistaken for the library', () => {
  // Old-style lockfile without importers: only the package list can answer.
  const lock = `lockfileVersion: '6.0'\n\npackages:\n\n  /@types/jsonwebtoken@9.0.10:\n    resolution: {integrity: sha512-x}\n\n  /jsonwebtoken@9.0.3:\n    resolution: {integrity: sha512-y}\n`;
  const root = repo({
    'package.json': { name: 'app', dependencies: { jsonwebtoken: '^9.0.0' }, devDependencies: { '@types/jsonwebtoken': '^9.0.0' } },
    'pnpm-lock.yaml': lock,
  });
  assert.equal(resolveIn(root, '', 'jsonwebtoken')?.version, '9.0.3');
});

test('a dependency taken from a git commit has no version to report', () => {
  for (const ref of ['github:logto-io/node-oidc-provider#4b5e973a2d68', 'logto-io/node-oidc-provider#4b5e973', 'git+https://example.com/x.git#9.5.0', 'workspace:*', 'catalog:']) {
    const root = repo({ 'package.json': { name: 'app', dependencies: { 'oidc-provider': ref }, devDependencies: { '@types/oidc-provider': '^9.5.0' } } });
    assert.equal(resolveIn(root, '', 'oidc-provider'), undefined, ref);
  }
  // The type package's version in a lockfile is not the library's version either.
  const root = repo({
    'package.json': { name: 'app', dependencies: { 'oidc-provider': 'github:logto-io/node-oidc-provider#4b5e973a2d68' } },
    'pnpm-lock.yaml': "lockfileVersion: '9.0'\n\npackages:\n\n  '@types/oidc-provider@9.5.0':\n    resolution: {integrity: sha512-x}\n",
  });
  assert.equal(resolveIn(root, '', 'oidc-provider'), undefined);
});
