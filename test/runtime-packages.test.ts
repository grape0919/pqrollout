// Node.js pins per package. One repository can hold a service on a current
// Node.js and a tool on an old one; the old pin must count against the package
// it runs, not against every package in the repository.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

const VERIFY = `import { jwtVerify, createRemoteJWKSet } from 'jose';
const jwks = createRemoteJWKSet(new URL('https://issuer.example/jwks'));
export const check = (t: string) => jwtVerify(t, jwks, { algorithms: ['RS256', 'ML-DSA-65'] });
`;
const HMAC = `import jwt from 'jsonwebtoken';
export const check = (t: string) => jwt.verify(t, process.env.SECRET!, { algorithms: ['HS256'] });
`;
const BASE = {
  'package.json': { name: 'mono', private: true, workspaces: ['packages/*'] },
  'packages/api/package.json': { name: 'api', dependencies: { jose: '^6.2.0' } },
  'packages/api/src/verify.ts': VERIFY,
  'packages/web/package.json': { name: 'web', dependencies: { jose: '^6.2.0' } },
  'packages/web/src/verify.ts': VERIFY,
};

function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-runtime-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
interface Out {
  findings: { rule: string; level: string; where: string; packages?: string[] }[];
  gate: { passed: boolean; violations: { rule: string }[] };
  gateByPackage?: { package: string; passed: boolean }[];
  runtime: { source: string; raw: string; major?: number; minor?: number }[];
}
const check = (dir: string, ...args: string[]) => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', dir, '--json', '--stage', 'accept-new', ...args], { encoding: 'utf8' });
  const out = JSON.parse(r.stdout) as Out;
  return { code: r.status, ...out, runtimeFindings: out.findings.filter((f) => f.rule.startsWith('runtime-')) };
};

test('a Dockerfile inside one package counts against that package only', () => {
  const root = repo({ ...BASE, '.nvmrc': '26.15.0\n', 'packages/web/Dockerfile': 'FROM node:22-alpine\nCOPY . .\nCMD ["node", "server.js"]\n' });
  const r = check(root);
  const old = r.runtimeFindings.find((f) => f.rule === 'runtime-lacks-ml-dsa')!;
  assert.deepEqual(old.packages, ['packages/web']);
  assert.match(old.where, /in packages\/web$/);
  assert.deepEqual(r.gateByPackage!.map((p) => [p.package, p.passed]), [['packages/api', true], ['packages/web', false]]);
  assert.equal(check(root, '--package', 'packages/api').code, 0);
  assert.equal(check(root, '--package', 'packages/web').code, 1);
});

test('a pin at the root counts against every package', () => {
  const r = check(repo({ ...BASE, '.nvmrc': '22.11.0\n' }));
  const old = r.runtimeFindings.find((f) => f.rule === 'runtime-lacks-ml-dsa')!;
  assert.deepEqual(old.packages, ['packages/api', 'packages/web']);
  assert.doesNotMatch(old.where, / in packages/);
  assert.equal(r.code, 1);
});

test('an old pin in a package that handles no JWTs is reported but blocks nothing', () => {
  const r = check(
    repo({
      ...BASE,
      '.nvmrc': '26.15.0\n',
      'packages/docs/package.json': { name: 'docs' },
      'packages/docs/build.ts': 'export const build = () => 1;\n',
      'packages/docs/Dockerfile': 'FROM node:18\nCMD ["node", "server.js"]\n',
    }),
  );
  assert.equal(r.code, 0);
  assert.deepEqual(r.runtimeFindings.map((f) => [f.rule, f.level]), [['runtime-old-elsewhere', 'info']]);
});

test('a directory of Dockerfiles with no code of its own builds the services beside it', () => {
  const r = check(
    repo({
      ...BASE,
      'packages/docker/package.json': { name: 'docker' },
      'packages/docker/api/Dockerfile': 'FROM node:22.11.0-alpine\nCMD ["node", "server.js"]\n',
    }),
  );
  const old = r.runtimeFindings.find((f) => f.rule === 'runtime-lacks-ml-dsa')!;
  assert.deepEqual(old.packages, ['packages/api', 'packages/web']);
  assert.equal(r.code, 1);
});

test('an old pin on an HMAC-only package is a warning, not a blocker', () => {
  const r = check(
    repo({
      ...BASE,
      '.nvmrc': '26.15.0\n',
      'packages/internal/package.json': { name: 'internal', dependencies: { jsonwebtoken: '^9.0.0' } },
      'packages/internal/src/verify.ts': HMAC,
      'packages/internal/.nvmrc': '20.11.0\n',
    }),
  );
  const old = r.runtimeFindings.find((f) => f.rule === 'runtime-lacks-ml-dsa')!;
  assert.equal(old.level, 'warning');
  assert.deepEqual(old.packages, ['packages/internal']);
  assert.equal(r.code, 0);
});

test('a version file inside a package is read', () => {
  const r = check(repo({ ...BASE, 'packages/api/.node-version': '22.11.0\n' }));
  assert.ok(r.runtime.some((h) => h.source === 'packages/api/.node-version'));
  assert.deepEqual(r.runtimeFindings.find((f) => f.rule === 'runtime-lacks-ml-dsa')!.packages, ['packages/api']);
});

test('a Dockerfile ARG default is filled into the image tag', () => {
  const dockerfile = (v: string) => `ARG NODE_VERSION=${v}\nARG ALPINE=3.24\nFROM --platform=$BUILDPLATFORM node:\${NODE_VERSION}-alpine\${ALPINE} AS build\nCMD ["node", "server.js"]\n`;
  const single = (v: string) =>
    check(repo({ 'package.json': { name: 'app', dependencies: { jose: '^6.2.0' } }, 'src/verify.ts': VERIFY, Dockerfile: dockerfile(v) }));
  const current = single('26.13.1');
  assert.deepEqual(current.runtime.map((h) => [h.raw, h.major, h.minor]), [['26.13.1-alpine3.24', 26, 13]]);
  assert.deepEqual(current.runtimeFindings, []);
  assert.equal(single('22.11.0').runtimeFindings[0]!.rule, 'runtime-lacks-ml-dsa');
  // No default: the tag stays unreadable.
  const unknown = check(repo({ 'package.json': { name: 'app', dependencies: { jose: '^6.2.0' } }, 'src/verify.ts': VERIFY, Dockerfile: 'ARG NODE_VERSION\nFROM node:${NODE_VERSION}\nCMD ["node", "server.js"]\n' }));
  assert.equal(unknown.runtimeFindings[0]!.rule, 'runtime-unknown');
});

test('a workspace member checked on its own is held to the pin at the workspace root', () => {
  const root = repo({
    ...BASE,
    '.nvmrc': '22.11.0\n',
    'package-lock.json': {
      lockfileVersion: 3,
      packages: { '': { name: 'mono' }, 'packages/api': { name: 'api' }, 'node_modules/jose': { version: '6.2.4' } },
    },
  });
  const api = check(join(root, 'packages/api'));
  assert.ok(api.runtime.some((h) => h.source === '.nvmrc (workspace root)'));
  assert.deepEqual(api.gate.violations.map((v) => v.rule), ['runtime-lacks-ml-dsa']);
  assert.equal(api.code, 1);
  // web is not listed in that lockfile, so the root's pin is not applied to it.
  assert.equal(check(join(root, 'packages/web')).code, 0);
});

test('a single-package project is judged as before', () => {
  const r = check(repo({ 'package.json': { name: 'app', dependencies: { jose: '^6.2.0' } }, 'src/verify.ts': VERIFY, '.nvmrc': '22\n', Dockerfile: 'FROM node:20\nCMD ["node", "server.js"]\n' }));
  const old = r.runtimeFindings.filter((f) => f.rule === 'runtime-lacks-ml-dsa');
  assert.equal(old.length, 1);
  assert.equal(old[0]!.level, 'blocker');
  assert.equal(old[0]!.where, '.nvmrc: 22; Dockerfile: 20');
  assert.equal(r.code, 1);
});
