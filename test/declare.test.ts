// Algorithms declared in the project file for sites whose code does not state them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-declare-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
type Out = {
  summary: { verdict: string; byClass: Record<string, number>; declared: number };
  findings: { rule: string; level: string; where: string; message: string }[];
  sites: { file: string; line: number; api: string; algorithms: { kind: string; values?: string[]; declared?: string } }[];
  gate?: {
    passed: boolean;
    applicable: boolean;
    violations: { rule: string; where: string }[];
    unverified: { where: string }[];
    declared: { where: string; api: string; algorithms: string[]; reason: string }[];
  };
};
const run = (root: string, ...args: string[]) => spawnSync(process.execPath, ['src/detect/cli.ts', root, ...args], { encoding: 'utf8' });
const check = (root: string, ...args: string[]) => JSON.parse(run(root, '--json', ...args).stdout) as Out;

const PKG = { name: 'api', dependencies: { jsonwebtoken: '^9.0.2' } };
// A helper whose algorithm comes from its caller: the code does not say what it is.
const TOKENS = [
  "import jwt from 'jsonwebtoken';",
  'export function issue(payload: object, secret: string, algorithm: jwt.Algorithm) {',
  '  return jwt.sign(payload, secret, { algorithm });',
  '}',
  'export function check(token: string, secret: string, algorithm: jwt.Algorithm) {',
  '  return jwt.verify(token, secret, { algorithms: [algorithm] });',
  '}',
  '',
].join('\n');
const REASON = 'JWT_ALGORITHM is HS256 in every environment (deploy/values.yaml)';

test('without a declaration the sites are not judged', () => {
  const out = check(repo({ 'package.json': PKG, 'src/tokens.ts': TOKENS }), '--stage', 'accept-new');
  assert.equal(out.summary.byClass.unresolved, 2);
  assert.equal(out.summary.declared, 0);
  assert.equal(out.findings.filter((f) => f.rule === 'algorithms-not-readable').length, 2);
  assert.match(out.summary.verdict, /Could not tell/);
});

test('a declaration for the file gives both sites their algorithms and says where they came from', () => {
  const out = check(
    repo({
      'package.json': PKG,
      'src/tokens.ts': TOKENS,
      'pq-migration.json': { sites: [{ file: 'src/tokens.ts', algorithms: ['HS256'], reason: REASON }] },
    }),
    '--stage',
    'accept-new',
    '--strict',
  );
  assert.equal(out.summary.byClass.hmac, 2);
  assert.equal(out.summary.byClass.unresolved, 0);
  assert.equal(out.summary.declared, 2);
  assert.match(out.summary.verdict, /Only HMAC/);
  assert.deepEqual(out.sites.map((s) => [s.line, s.algorithms]), [
    [3, { kind: 'literal', values: ['HS256'], declared: REASON }],
    [6, { kind: 'literal', values: ['HS256'], declared: REASON }],
  ]);
  assert.equal(out.findings.filter((f) => f.rule === 'algorithms-not-readable').length, 0);
  const notes = out.findings.filter((f) => f.rule === 'algorithms-declared');
  assert.deepEqual(notes.map((f) => [f.level, f.where]), [['info', 'src/tokens.ts:3'], ['info', 'src/tokens.ts:6']]);
  assert.ok(notes[0]!.message.includes(REASON));
  assert.equal(out.gate?.passed, true);
  assert.deepEqual(out.gate?.unverified, []);
  assert.deepEqual(out.gate?.declared.map((d) => [d.where, d.api, d.algorithms.join()]), [
    ['src/tokens.ts:3', 'jsonwebtoken.sign', 'HS256'],
    ['src/tokens.ts:6', 'jsonwebtoken.verify', 'HS256'],
  ]);
});

test('declared algorithms are held to the stage like written ones', () => {
  const root = repo({
    'package.json': PKG,
    'src/tokens.ts': TOKENS,
    'pq-migration.json': { sites: [{ file: 'src/tokens.ts', line: 6, api: 'jsonwebtoken.verify', algorithms: ['RS256'], reason: 'verifies the partner tokens, RS256' }] },
  });
  const out = check(root, '--stage', 'accept-new');
  assert.deepEqual(out.sites.map((s) => s.algorithms.kind), ['unresolved', 'literal']);
  assert.ok(out.gate?.violations.some((v) => v.rule === 'verifier-does-not-accept-target' && v.where === 'src/tokens.ts:6'));
  assert.equal(out.gate?.passed, false);
  // The text report lists what was taken from the project file under the gate.
  const text = run(root, '--stage', 'accept-new').stdout;
  assert.match(text, /Judged on algorithms from the project file, not the code \(1\):\n {4}src\/tokens\.ts:6 {2}jsonwebtoken\.verify RS256 {2}\[verifies the partner tokens, RS256\]/);
  assert.match(text, /\(1 with algorithms declared in the project file\)/);
});

test('a declaration that matches no site is reported, and the site stays unread', () => {
  const out = check(
    repo({
      'package.json': PKG,
      'src/tokens.ts': TOKENS,
      'pq-migration.json': { sites: [{ file: 'src/tokens.ts', line: 7, algorithms: ['HS256'], reason: REASON }] },
    }),
  );
  const stale = out.findings.find((f) => f.rule === 'declaration-unused');
  assert.equal(stale?.level, 'warning');
  assert.equal(stale?.where, 'pq-migration.json sites[0]');
  assert.match(stale!.message, /src\/tokens\.ts:7/);
  assert.equal(out.summary.byClass.unresolved, 2);
});

test('the code wins where it states the algorithms', () => {
  const out = check(
    repo({
      'package.json': PKG,
      'src/tokens.ts': "import jwt from 'jsonwebtoken';\nexport const check = (t: string, s: string) => jwt.verify(t, s, { algorithms: ['HS256'] });\n",
      'pq-migration.json': {
        sites: [
          { file: 'src/tokens.ts', algorithms: ['RS256'], reason: 'wrong' },
          { file: 'src/tokens.ts', algorithms: ['HS256'], reason: 'same as the code' },
        ],
      },
    }),
  );
  assert.deepEqual(out.sites[0]!.algorithms, { kind: 'literal', values: ['HS256'] });
  const ignored = out.findings.filter((f) => f.rule === 'declaration-not-applied');
  assert.deepEqual(ignored.map((f) => f.level), ['warning', 'info']);
  assert.match(ignored[0]!.message, /the code states HS256/);
  assert.equal(out.summary.declared, 0);
});

test('a second entry for a site that is already declared is ignored and reported', () => {
  const out = check(
    repo({
      'package.json': PKG,
      'src/tokens.ts': TOKENS,
      'pq-migration.json': {
        sites: [
          { file: './src/tokens.ts', api: 'jsonwebtoken.verify', algorithms: ['HS256'], reason: REASON },
          { file: 'src/tokens.ts', line: 6, algorithms: ['RS256'], reason: 'conflicting' },
        ],
      },
    }),
  );
  assert.deepEqual(out.sites.map((s) => s.algorithms.values?.join() ?? s.algorithms.kind), ['unresolved', 'HS256']);
  const dup = out.findings.find((f) => f.rule === 'declaration-not-applied');
  assert.equal(dup?.where, 'src/tokens.ts:6');
  assert.match(dup!.message, /earlier entry/);
});

test('a malformed declaration stops the run with exit code 2', () => {
  for (const [entry, error] of [
    [{ file: 'src/tokens.ts', algorithms: ['HS256'] }, /sites\[0\]: "reason" is missing \(why these are the algorithms in use\)/],
    [{ file: 'src/tokens.ts', algorithms: ['HMAC'], reason: 'x' }, /sites\[0\]\.algorithms\[0\]: "HMAC" is not allowed \(a JWS algorithm name/],
    [{ file: 'src/tokens.ts', algorithms: [], reason: 'x' }, /sites\[0\]\.algorithms: needs at least 1 entry/],
    [{ algorithms: ['HS256'], reason: 'x' }, /sites\[0\]: "file" is missing/],
    [{ file: 'src/tokens.ts', line: 0, algorithms: ['HS256'], reason: 'x' }, /sites\[0\]\.line: must be at least 1/],
    [{ file: 'src/tokens.ts', algorithms: ['HS256'], reason: '   ' }, /sites\[0\]\.reason: "   " is not allowed/],
    [{ file: 'src/tokens.ts', algorithms: ['HS256'], reason: 'x', lines: 3 }, /sites\[0\]: unknown key "lines"/],
  ] as const) {
    const r = run(repo({ 'package.json': PKG, 'src/tokens.ts': TOKENS, 'pq-migration.json': { sites: [entry] } }), '--json');
    assert.equal(r.status, 2, JSON.stringify(entry));
    assert.match(r.stderr, error);
  }
  const notList = run(repo({ 'package.json': PKG, 'pq-migration.json': { sites: {} } }));
  assert.equal(notList.status, 2);
  assert.match(notList.stderr, /sites: must be a list, not an object/);
});

test('an unreadable site points to the project file, and the gate fails on it until it is declared', () => {
  const root = repo({ 'package.json': PKG, 'src/tokens.ts': TOKENS });
  const out = check(root);
  for (const f of out.findings.filter((x) => x.rule === 'algorithms-not-readable')) {
    assert.match(f.message, /declare it under "sites" in pq-migration\.json\.$/);
  }
  const before = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--stage', 'accept-new'], { encoding: 'utf8' });
  assert.equal(before.status, 1);
  assert.match(before.stdout, /STAGE GATE {2}accept-new, target ML-DSA-65: FAIL\n {2}No public-key JWT site of the project's own was read, but some sites could not be read, so it cannot pass\./);
  assert.match(before.stdout, /Not judged, failing the gate \(2\): sites of the project's own whose algorithms could not be read\n {4}src\/tokens\.ts:3 /);
  assert.match(before.stdout, /Declare the algorithms in use under "sites" in pq-migration\.json, or pass --allow-unjudged to let these through\./);
  // One of the two declared: the other still holds the gate back.
  writeFileSync(join(root, 'pq-migration.json'), JSON.stringify({ sites: [{ file: 'src/tokens.ts', line: 3, algorithms: ['HS256'], reason: REASON }] }));
  const half = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--stage', 'accept-new'], { encoding: 'utf8' });
  assert.equal(half.status, 1);
  assert.match(half.stdout, /Not judged, failing the gate \(1\): [^\n]*\n {4}src\/tokens\.ts:6 /);
  writeFileSync(join(root, 'pq-migration.json'), JSON.stringify({ sites: [{ file: 'src/tokens.ts', algorithms: ['HS256'], reason: REASON }] }));
  const after = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--stage', 'accept-new'], { encoding: 'utf8' });
  assert.equal(after.status, 0, after.stdout);
  assert.doesNotMatch(after.stdout, /failing the gate/);
});

test('allowUnjudged in the project file lets unreadable sites through and says so; --strict still wins', () => {
  const root = repo({ 'package.json': PKG, 'src/tokens.ts': TOKENS, 'pq-migration.json': { stage: 'accept-new', allowUnjudged: true } });
  const lenient = run(root);
  assert.equal(lenient.status, 0, lenient.stdout);
  assert.match(lenient.stdout, /--allow-unjudged: the project's own unreadable sites are not counted against the gate\./);
  assert.match(lenient.stdout, /Not judged \(2\):/);
  assert.equal(run(root, '--strict').status, 1);
  assert.equal(run(repo({ 'package.json': PKG, 'src/tokens.ts': TOKENS }), '--stage', 'accept-new', '--allow-unjudged').status, 0);
});
