// Install test: packs the project, installs the tarball into an empty project
// in a temporary folder, and runs the installed command from there. This is the
// path a user takes; dist.smoke.mjs only runs dist/ from inside the repository,
// where the repository's own node_modules can hide a missing dependency.
//
//   npm run test:install
//
// Needs network access (the install fetches the package's dependencies).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const repo = resolve('.');
let work;
let app;
let installed;

const sh = (cmd, cwd) => {
  const r = spawnSync(cmd, { cwd, shell: true, encoding: 'utf8' });
  return { code: r.status, out: r.stdout, err: r.stderr };
};
const cli = (...args) => {
  const r = spawnSync(process.execPath, [join(installed, 'dist', 'cli.js'), ...args], { cwd: app, encoding: 'utf8' });
  return { code: r.status, out: r.stdout, err: r.stderr };
};

// Not fs.cpSync: on Node 22.24 (Windows) it crashes the process when the source
// path has non-ASCII characters, which a user's folder may well have.
const copyDir = (from, to) => {
  mkdirSync(to, { recursive: true });
  for (const name of readdirSync(from)) {
    const src = join(from, name);
    if (statSync(src).isDirectory()) copyDir(src, join(to, name));
    else copyFileSync(src, join(to, name));
  }
};

before(() => {
  work = mkdtempSync(join(tmpdir(), 'pqrollout-install-'));
  app = join(work, 'app');
  mkdirSync(app);
  // PQROLLOUT_TARBALL names a tarball built elsewhere (CI builds once and tests it on every
  // runtime, including those too old to build it). Otherwise pack the project here.
  let tarballPath = process.env.PQROLLOUT_TARBALL && resolve(process.env.PQROLLOUT_TARBALL);
  if (tarballPath) {
    assert.ok(existsSync(tarballPath), `PQROLLOUT_TARBALL does not exist: ${tarballPath}`);
  } else {
    const pack = sh(`npm pack --silent --pack-destination "${work}"`, repo);
    assert.equal(pack.code, 0, `npm pack failed: ${pack.err}`);
    const tarball = readdirSync(work).find((f) => f.endsWith('.tgz'));
    assert.ok(tarball, 'npm pack produced no tarball');
    tarballPath = join(work, tarball);
  }
  writeFileSync(join(app, 'package.json'), JSON.stringify({ name: 'install-check', private: true }));
  const install = sh(`npm install --silent --no-audit --no-fund "${tarballPath}"`, app);
  assert.equal(install.code, 0, `npm install failed: ${install.err}`);
  installed = join(app, 'node_modules', 'pqrollout');
  // The projects to check live outside the package, as a user's would.
  copyDir(join(repo, 'fixtures'), join(app, 'fixtures'));
});

after(() => {
  if (work) rmSync(work, { recursive: true, force: true });
});

test('the installed package holds the build and nothing from the repository', () => {
  assert.deepEqual(readdirSync(installed).sort(), ['CHANGELOG.md', 'LICENSE', 'NOTICE', 'README.md', 'dist', 'docs', 'package.json', 'schema']);
  assert.deepEqual(readdirSync(join(installed, 'docs')), ['rules.md']);
  assert.ok(existsSync(join(app, 'node_modules', 'typescript')), 'typescript was not installed as a dependency');
});

test('the installed package brings in only its declared dependency', () => {
  const others = readdirSync(join(app, 'node_modules')).filter((d) => !d.startsWith('.'));
  assert.deepEqual(others.sort(), ['pqrollout', 'typescript']);
});

test('the command on the path runs (bin link)', () => {
  const r = sh('npm exec --no -- pqrollout --help', app);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /check/);
});

test('check: passes a prepared project and fails the unprepared one', () => {
  const ok = cli('check', 'fixtures/stages/accept-new', '--stage', 'accept-new', '--json');
  assert.equal(ok.code, 0, ok.err);
  assert.equal(JSON.parse(ok.out).gate.passed, true);
  const bad = cli('check', 'fixtures/sample-app', '--stage', 'accept-new', '--json');
  assert.equal(bad.code, 1, bad.err);
  assert.equal(JSON.parse(bad.out).gate.passed, false);
});

test('fleet: the installed command finds the installed check command', () => {
  const ok = cli('fleet', '--json', '--issuer', 'fixtures/stages/emit-new', '--verifier', 'fixtures/stages/accept-new');
  assert.equal(ok.code, 0, ok.err);
  const bad = cli('fleet', '--json', '--issuer', 'fixtures/stages/emit-new', '--verifier', 'fixtures/sample-app');
  assert.equal(bad.code, 1, bad.err);
});

test('check: the project file is checked against the schema shipped in the package', () => {
  // The path an editor is pointed at with "$schema".
  assert.ok(existsSync(join(app, 'node_modules', 'pqrollout', 'schema', 'pq-migration.schema.json')));
  const project = join(work, 'project');
  copyDir(join(app, 'fixtures', 'stages', 'accept-new'), project);
  writeFileSync(join(project, 'pq-migration.json'), JSON.stringify({ $schema: './node_modules/pqrollout/schema/pq-migration.schema.json', stage: 'accept-new' }));
  const ok = cli('check', project, '--json');
  assert.equal(ok.code, 0, ok.err);
  assert.equal(JSON.parse(ok.out).schemaVersion, 1);
  writeFileSync(join(project, 'pq-migration.json'), JSON.stringify({ stage: 'accept-new', strcit: true }));
  const bad = cli('check', project);
  assert.equal(bad.code, 2);
  assert.match(bad.err, /unknown key "strcit"/);
});

test('probe: an unreachable issuer is a read error (exit 2), not a crash', () => {
  const r = cli('probe', 'http://127.0.0.1:9/');
  assert.equal(r.code, 2, r.out + r.err);
});

test('the installed command knows its own version', () => {
  const r = cli('--version');
  assert.equal(r.code, 0);
  assert.equal(r.out.trim(), JSON.parse(readFileSync(join(repo, 'package.json'), 'utf8')).version);
});
