// A package checked on its own directory has no lockfile when it is a member
// of a workspace: the lockfile sits at the workspace root, above the directory
// being checked. It has to be found there, and a lockfile above that belongs
// to an unrelated project must not be used.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { workspaceAbove } from '../src/detect/project.ts';

const verifier = (algs: string) => `import { jwtVerify, createRemoteJWKSet } from 'jose';
const jwks = createRemoteJWKSet(new URL('https://issuer.example/jwks'));
export const check = (t: string) => jwtVerify(t, jwks, { algorithms: [${algs}] });
`;
const SIGNER = `import { SignJWT } from 'jose';
export const issue = (key: CryptoKey) => new SignJWT({}).setProtectedHeader({ alg: 'RS256' }).sign(key);
`;

function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-wsabove-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
const PACKAGES = {
  'packages/api/package.json': { name: 'api', dependencies: { jose: '^5.9.0' } },
  'packages/api/src/verify.ts': verifier("'RS256', 'ML-DSA-65'"),
  'packages/web/package.json': { name: 'web', dependencies: { jose: '^6.0.0' } },
  'packages/web/src/verify.ts': verifier("'RS256', 'ML-DSA-65'"),
  'packages/auth/package.json': { name: 'auth', dependencies: { jose: '^6.0.0' } },
  'packages/auth/src/issue.ts': SIGNER,
};
const NPM = {
  'package.json': { name: 'mono', private: true, workspaces: ['packages/*'] },
  'package-lock.json': {
    lockfileVersion: 3,
    packages: {
      '': { name: 'mono', workspaces: ['packages/*'] },
      'packages/api': { name: 'api' },
      'packages/web': { name: 'web' },
      'packages/auth': { name: 'auth' },
      'node_modules/jose': { version: '6.2.4' },
      'packages/api/node_modules/jose': { version: '5.10.0' },
    },
  },
  ...PACKAGES,
};

const check = (dir: string, ...args: string[]) => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', dir, '--json', ...args], { encoding: 'utf8' });
  const out = JSON.parse(r.stdout) as { summary: { workspaceRoot?: string }; findings: { rule: string; level: string; where: string }[] };
  return { code: r.status, workspaceRoot: out.summary.workspaceRoot, jose: out.findings.find((f) => f.where.startsWith('jose'))! };
};

test('npm workspace member: its nested version is read from the lockfile above', () => {
  const root = repo(NPM);
  const api = check(join(root, 'packages/api'), '--stage', 'accept-new');
  assert.equal(api.jose.where, 'jose@5.10.0 (lockfile)');
  assert.equal(api.jose.rule, 'verifier-cannot-accept-ml-dsa');
  assert.equal(api.code, 1);
  assert.equal(api.workspaceRoot, root);
});

test('npm workspace member: the hoisted version applies where nothing is nested', () => {
  const root = repo(NPM);
  const web = check(join(root, 'packages/web'), '--stage', 'accept-new');
  assert.equal(web.jose.where, 'jose@6.2.4 (lockfile)');
  assert.equal(web.code, 0);
});

test('a lockfile above that does not list the directory is not used', () => {
  // An unrelated project that merely sits inside another one, as this repository's fixtures do.
  const root = repo({
    'package.json': { name: 'outer', private: true },
    'package-lock.json': { lockfileVersion: 3, packages: { '': { name: 'outer' }, 'node_modules/jose': { version: '6.2.4' } } },
    'node_modules/jose/package.json': { name: 'jose', version: '6.2.4' },
    'examples/app/package.json': { name: 'app', dependencies: { jose: '^6.0.0' } },
    'examples/app/src/verify.ts': verifier("'RS256'"),
  });
  const app = check(join(root, 'examples/app'));
  assert.equal(app.jose.where, 'jose@6.0.0 (declared range)');
  assert.equal(app.jose.rule, 'verifier-untested');
  assert.equal(app.workspaceRoot, undefined);
});

test('the search stops at the first lockfile above: a workspace further up is not consulted', () => {
  const root = repo({
    ...NPM,
    'packages/web/vendor/package-lock.json': { lockfileVersion: 3, packages: { '': { name: 'vendor' } } },
    'packages/web/vendor/tool/package.json': { name: 'tool', dependencies: { jose: '^6.0.0' } },
  });
  assert.equal(workspaceAbove(join(root, 'packages/web/vendor/tool')), undefined);
});

test('pnpm workspace member: read from its importer block', () => {
  const lock = `lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  packages/api:\n    dependencies:\n      jose:\n        specifier: ^5.9.0\n        version: 5.10.0\n\n  packages/web:\n    dependencies:\n      jose:\n        specifier: ^6.0.0\n        version: 6.2.4\n\npackages:\n\n  jose@5.10.0:\n    resolution: {integrity: sha512-x}\n\n  jose@6.2.4:\n    resolution: {integrity: sha512-y}\n`;
  const root = repo({ 'package.json': { name: 'mono', private: true }, 'pnpm-workspace.yaml': "packages:\n  - 'packages/*'\n", 'pnpm-lock.yaml': lock, ...PACKAGES });
  assert.equal(check(join(root, 'packages/api')).jose.where, 'jose@5.10.0 (lockfile)');
  assert.equal(check(join(root, 'packages/web')).jose.where, 'jose@6.2.4 (lockfile)');
  // auth has no importer block in this lockfile, so it is not treated as a member.
  assert.equal(check(join(root, 'packages/auth')).jose.where, 'jose@6.0.0 (declared range)');
});

test('yarn workspace member: by the workspaces list (classic) or the lockfile entry (berry)', () => {
  const classic = `# yarn lockfile v1\n\n\njose@^5.9.0:\n  version "5.10.0"\n\njose@^6.0.0:\n  version "6.2.4"\n`;
  const a = repo({ 'package.json': { name: 'mono', private: true, workspaces: { packages: ['packages/*'] } }, 'yarn.lock': classic, ...PACKAGES });
  assert.equal(check(join(a, 'packages/api')).jose.where, 'jose@5.10.0 (lockfile)');
  assert.equal(check(join(a, 'packages/web')).jose.where, 'jose@6.2.4 (lockfile)');

  const berry = `__metadata:\n  version: 8\n\n"api@workspace:packages/api":\n  version: 0.0.0-use.local\n  resolution: "api@workspace:packages/api"\n\n"jose@npm:^5.9.0":\n  version: 5.10.0\n\n"jose@npm:^6.0.0":\n  version: 6.2.4\n`;
  const b = repo({ 'package.json': { name: 'mono', private: true }, 'yarn.lock': berry, ...PACKAGES });
  assert.equal(check(join(b, 'packages/api')).jose.where, 'jose@5.10.0 (lockfile)');
  // web has no workspace entry in this lockfile and no workspaces list covers it.
  assert.equal(check(join(b, 'packages/web')).jose.where, 'jose@6.0.0 (declared range)');
});

test('fleet: services named by their package directories get the workspace versions', () => {
  const root = repo(NPM);
  const fleet = (...verifiers: string[]) => {
    const r = spawnSync(
      process.execPath,
      ['src/fleet/cli.ts', '--json', '--issuer', join(root, 'packages/auth'), ...verifiers.flatMap((v) => ['--verifier', join(root, v)]), '--stage', 'accept-new'],
      { encoding: 'utf8' },
    );
    return { code: r.status, ...(JSON.parse(r.stdout) as { reached: string; next: string }) };
  };
  // web lists the target and holds jose 6.2.4: ready.
  const ok = fleet('packages/web');
  assert.equal(ok.reached, 'accept-new');
  assert.equal(ok.code, 0);
  // api lists the target too, but its jose 5.10.0 cannot verify it. Without the
  // workspace lockfile this read "^5.9.0", the same answer by luck; the web
  // case above is the one that used to come out as unknown.
  const held = fleet('packages/web', 'packages/api');
  assert.equal(held.reached, 'not started');
  assert.match(held.next, /api/);
  assert.equal(held.code, 1);
});
