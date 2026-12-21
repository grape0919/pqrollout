// A repository with several packages gets one verdict per package, so a
// package that could be read is not hidden by one that could not.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

interface Pkg { package: string; sites: number; verdict: string }
const check = (dir: string, ...args: string[]) => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', dir, ...args], { encoding: 'utf8' });
  return { code: r.status, out: r.stdout };
};
const packagesOf = (dir: string) => {
  const j = JSON.parse(check(dir, '--json').out) as { packages: Pkg[]; summary: { verdict: string } };
  return { verdict: j.summary.verdict, byName: Object.fromEntries(j.packages.map((p) => [p.package, p.verdict])) };
};

// The caller chooses the algorithm, as in a tool that signs tokens for its users.
const CALLER_CHOOSES = `import * as jose from 'jose';
export const generate = (payload: jose.JWTPayload, algorithm: string, key: Uint8Array) =>
  new jose.SignJWT(payload).setProtectedHeader({ alg: algorithm }).sign(key);
`;
function monorepo(...names: ('hmac' | 'public-key' | 'unreadable')[]) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-mono-'));
  writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'root', private: true, workspaces: ['packages/*'] }));
  for (const n of names) {
    const dir = join(root, 'packages', n);
    if (n === 'hmac') cpSync('fixtures/stages/hmac-only', dir, { recursive: true });
    else if (n === 'public-key') cpSync('fixtures/stages/accept-new', dir, { recursive: true });
    else {
      mkdirSync(join(dir, 'src'), { recursive: true });
      writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: n, dependencies: { jose: '^6.0.0' } }));
      writeFileSync(join(dir, 'src', 'generate.ts'), CALLER_CHOOSES);
    }
  }
  return root;
}

test('an HMAC-only package is reported as such next to one that could not be read', () => {
  const r = packagesOf(monorepo('hmac', 'unreadable'));
  assert.deepEqual(r.byName, { 'packages/hmac': 'hmac-only', 'packages/unreadable': 'undetermined' });
  // The repository as a whole stays undetermined, and points at the breakdown.
  assert.match(r.verdict, /Could not tell/);
  assert.match(r.verdict, /BY PACKAGE/);
});

test('public-key, HMAC-only and unreadable packages are told apart', () => {
  const r = packagesOf(monorepo('hmac', 'public-key', 'unreadable'));
  assert.deepEqual(r.byName, {
    'packages/hmac': 'hmac-only',
    'packages/public-key': 'public-key',
    'packages/unreadable': 'undetermined',
  });
  assert.doesNotMatch(r.verdict, /Could not tell/);
});

test('the breakdown is printed only when more than one package handles JWTs', () => {
  assert.match(check(monorepo('hmac', 'public-key')).out, /BY PACKAGE \(2\)\n\s+packages\/hmac\s+HMAC only/);
  assert.doesNotMatch(check('fixtures/stages/hmac-only').out, /BY PACKAGE/);
});

test('a single-package project is listed as "."', () => {
  assert.deepEqual(packagesOf('fixtures/stages/hmac-only').byName, { '.': 'hmac-only' });
});
