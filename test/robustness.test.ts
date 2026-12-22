// Input written to slow the tool down, crash it, or hide code from it. A pull request from outside
// can contain any of these, and the checks run on it in CI.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

function repo(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-robust-'));
  for (const [path, body] of Object.entries({ 'package.json': '{"name":"x","dependencies":{"jsonwebtoken":"^9"}}', '.nvmrc': '24.11', ...files })) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), body);
  }
  return root;
}
const run = (root: string, ...args: string[]) => spawnSync(process.execPath, ['src/cli.ts', 'check', root, ...args], { encoding: 'utf8', timeout: 30_000 });

const IMPORT = "import jwt from 'jsonwebtoken';\n";
const HMAC = `${IMPORT}jwt.verify(t, k, { algorithms: ['HS256'] });\n`;
const fill = (s: string) => s.repeat(Math.floor(900_000 / s.length));

// Each took time quadratic in the length of the file: 12 seconds at 100 KB, so many minutes here.
// Now a few seconds at most; the limit is wide so that a slow machine does not fail the test.
const SLOW: Record<string, Record<string, string>> = {
  'blank lines': { 'src/a.ts': `${IMPORT}export${fill('\n')}x` },
  'a long host name': { 'src/a.ts': `${IMPORT}jwt.verify(t, k, { issuer: "https://${fill('a.')}" })` },
  'unfinished constants': { 'src/a.ts': `${IMPORT}/*${fill('export const a:')}*/` },
  'unfinished lists': { 'src/a.ts': `${IMPORT}/*${fill('export const a=[')}*/` },
  'unfinished imports': { 'src/a.ts': `${IMPORT}/*${fill('import a ')}*/` },
  'a Dockerfile of blank lines': { 'src/a.ts': HMAC, Dockerfile: `FROM node:24\nCOPY package.json .\n${fill('\n')}` },
  'a lockfile line of spaces': { 'src/a.ts': HMAC, 'yarn.lock': `# yarn lockfile v1\n\njsonwebtoken@^9:\n  version "9.0.3"\n  dependencies:\n    a${fill(' ')}"x\n` },
};
for (const [name, files] of Object.entries(SLOW)) {
  test(`does not hang on ${name}`, () => {
    const r = run(repo(files));
    assert.equal(r.signal, null, 'timed out');
    assert.equal(r.status, 0, r.stderr);
  });
}

test('code nested too deeply is a read error (exit 2) that names the file, not a stage that is not met', () => {
  const r = run(repo({ 'src/deep.ts': `${IMPORT}x = ${'('.repeat(50_000)}1${')'.repeat(50_000)}` }), '--stage', 'accept-new');
  assert.equal(r.status, 2);
  assert.match(r.stderr, /^Cannot read src\/deep\.ts: its code is nested too deeply\./);
});

test('a source file over 1 MB that names a JWT library is reported, not skipped in silence', () => {
  const big = `${IMPORT}jwt.verify(t, publicKey, { algorithms: ['RS256'] });\n//${'x'.repeat(1_000_000)}\n`;
  const root = repo({ 'src/a.ts': HMAC, 'src/big.ts': big, 'src/bundle.js': `//${'x'.repeat(1_000_000)}`, 'test/big.test.ts': big });
  const out = JSON.parse(run(root, '--json', '--stage', 'accept-new').stdout);
  assert.deepEqual(
    out.findings.filter((f: { rule: string }) => f.rule === 'file-too-large').map((f: { level: string; where: string }) => [f.level, f.where]),
    [['warning', 'src/big.ts']],
  );
  assert.match(out.summary.verdict, /One source file over 1 MB \(src\/big\.ts\) was not read; this verdict does not cover it\.$/);
  assert.deepEqual(out.gate.unverified.map((u: { where: string }) => u.where), ['src/big.ts']);
  assert.equal(run(root, '--stage', 'accept-new').status, 0);
  assert.equal(run(root, '--stage', 'accept-new', '--strict').status, 1);
});
