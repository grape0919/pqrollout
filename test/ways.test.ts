// The gate held to many ways of writing the same thing: code that accepts classical tokens only
// must fail it. What it can only name (libraries whose calls are not read) and what it does not
// see at all are listed here, so that the README's list of blind spots stays true.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { analyzeFile } from '../src/detect/analyze.ts';
import { aliasesIn, bareSpecifier } from '../src/detect/modules.ts';
import { scriptOf } from '../src/detect/project.ts';
import { FIRST, FIRST_QUIET, SECOND, SECOND_QUIET, THIRD, THIRD_QUIET, type Cases } from './ways.cases.ts';

/** Directories that are left out: build output, vendored code and tests. */
const NOT_SEEN = ['in dist dir only', 'in vendor dir', 'in spec-named product'];

async function run(cases: Cases) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-ways-'));
  const jobs = Object.entries(cases).map(([name, files], i) => ({ name, files, dir: join(root, String(i)) }));
  const results = new Map<string, 'fails' | 'named' | 'silent'>();
  const errors: string[] = [];
  const worker = async () => {
    for (let job; (job = jobs.shift()); ) {
      const { name, files, dir } = job;
      // other.js: a project whose only code is in a directory that is skipped would fail for having nothing to read.
      for (const [path, body] of Object.entries({ 'package.json': { name: 'x' }, '.nvmrc': '24.11\n', 'other.js': 'console.log(1);\n', ...files })) {
        mkdirSync(dirname(join(dir, path)), { recursive: true });
        writeFileSync(join(dir, path), typeof body === 'string' ? body : JSON.stringify(body));
      }
      const { code, out } = await new Promise<{ code: number | null; out: string }>((done) => {
        const p = spawn(process.execPath, ['src/detect/cli.ts', dir, '--stage', 'accept-new']);
        let out = '';
        p.stdout.on('data', (d) => (out += d));
        p.stderr.on('data', (d) => (out += d));
        p.on('close', (code) => done({ code, out }));
      });
      if (code !== 0 && code !== 1) errors.push(`${name}: exit ${code}\n${out}`);
      const named = Object.keys(files).some((f) => f !== 'package.json' && out.includes(f));
      results.set(name, code === 1 ? 'fails' : named ? 'named' : 'silent');
    }
  };
  await Promise.all(Array.from({ length: 4 }, worker));
  assert.deepEqual(errors, []);
  return (what: string) => [...results].filter(([, r]) => r === what).map(([name]) => name).sort();
}

test('ways of accepting classical tokens only: the gate fails, or at least names the file', { concurrency: true }, async (t) => {
  await Promise.all([
    t.test('the first collection', async () => {
      const got = await run(FIRST);
      assert.deepEqual(got('silent'), [...NOT_SEEN].sort());
      // Libraries that check another party's tokens, and nothing else.
      assert.deepEqual(got('named'), ['lib @auth/core', 'lib @auth0/nextjs-auth0', 'lib @workos-inc/node', 'lib express-openid-connect', 'lib passport-azure-ad']);
    }),
    t.test('the second collection, written after the corrections', async () => {
      const got = await run(SECOND);
      assert.deepEqual(got('silent'), []);
      assert.deepEqual(got('named'), []);
    }),
    t.test('the third collection: hono and @fastify/jwt', async () => {
      const got = await run(THIRD);
      assert.deepEqual(got('silent'), []);
      assert.deepEqual(got('named'), []);
    }),
    t.test('projects that do not accept classical tokens only pass', async () => {
      const got = await run({ ...FIRST_QUIET, ...SECOND_QUIET, ...THIRD_QUIET });
      assert.deepEqual(got('fails'), []);
    }),
  ]);
});

const sitesOf = (text: string) => analyzeFile('src/x.ts', text).sites.map((s) => [s.line, s.role, s.key, s.algorithms.kind === 'literal' ? s.algorithms.values.join('+') : s.algorithms.kind]);

test('hand-written verifiers whose call names the algorithm (twenty, openwork)', () => {
  const by = (call: string) => sitesOf(`import * as crypto from 'crypto';
export function check(token: string, k: any) {
  const [h, p, s] = token.split('.');
  return ${call};
}
`);
  const parts = "Buffer.from(h + '.' + p), ";
  assert.deepEqual(by(`crypto.verify('sha256', ${parts}{ key: k, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(s!))`), [[4, 'verify', 'public-key', 'RS256']]);
  assert.deepEqual(by(`crypto.verify('sha384', ${parts}{ key: k, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }, Buffer.from(s!))`), [[4, 'verify', 'public-key', 'PS384']]);
  assert.deepEqual(by(`crypto.subtle.verify('Ed25519', k, Buffer.from(s!), ${parts.slice(0, -2)})`), [[4, 'verify', 'public-key', 'EdDSA']]);
  assert.deepEqual(by(`crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, Buffer.from(s!), ${parts.slice(0, -2)})`), [[4, 'verify', 'public-key', 'ES256']]);
  assert.deepEqual(by(`crypto.subtle.verify('RSASSA-PKCS1-v1_5', k, Buffer.from(s!), ${parts.slice(0, -2)})`), [[4, 'verify', 'unknown', 'unresolved']]);
  // A shared secret: nothing to migrate.
  assert.deepEqual(by(`crypto.subtle.verify('HMAC', k, Buffer.from(s!), ${parts.slice(0, -2)})`), []);
});

test('scripts in components keep their line numbers, and an unclosed tag is no trap', () => {
  const vue = '<template>\n  <p>jwt.verify(a)</p>\n</template>\n<script setup lang="ts">\nconst a = 1;\n</script>\n<style>p {}</style>\n';
  assert.equal(scriptOf('A.vue', vue).split('\n')[4], 'const a = 1;');
  assert.equal(scriptOf('A.vue', vue).trim(), 'const a = 1;');
  assert.equal(scriptOf('A.astro', '---\nconst b = 2;\n---\n<p>x</p>\n<script>let c = 3;</script>\n').replace(/\s+/g, ' ').trim(), 'const b = 2; let c = 3;');
  const started = Date.now();
  scriptOf('A.vue', '<script>'.repeat(120_000));
  assert.ok(Date.now() - started < 2000);
});

test('specifiers written as addresses, and package.json names that stand for another package', () => {
  const names = ['npm:jose@5/jwt/verify', 'npm:@auth/core@0.3', 'jsr:@panva/jose@6', 'https://esm.sh/jose@5.2.0?target=es2022', 'https://deno.land/x/djwt@v3.0.2/mod.ts', 'https://cdn.jsdelivr.net/npm/jose@5/+esm', './jose', 'jose/jwt/verify'];
  assert.deepEqual(names.map(bareSpecifier), ['jose/jwt/verify', '@auth/core', 'jose', 'jose', '@zaubrik/djwt', 'jose', './jose', 'jose/jwt/verify']);
  assert.deepEqual(aliasesIn({ dependencies: { tokens: 'npm:jsonwebtoken@^9', a: '^1', b: 'npm:@x/y@1.0.0' }, imports: { jose: 'npm:jose@5', j: 'https://deno.land/x/jose@v4/index.ts' } }), [['tokens', 'jsonwebtoken'], ['b', '@x/y'], ['j', 'jose']]);
});

test('ToolJet: a path of the project that has "oidc" in it is not a package', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pqrollout-ways-'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'x', dependencies: { 'some-jwt-verifier': '1' } }));
  writeFileSync(join(dir, 'a.ts'), "import { Sync } from '@entities/sso_config_oidc.entity';\nimport { verify } from 'some-jwt-verifier';\nimport t from 'other';\nexport const x = [new Sync(), verify('')];\n");
  const out = spawnSync(process.execPath, ['src/detect/cli.ts', dir], { encoding: 'utf8' }).stdout;
  assert.match(out, /some-jwt-verifier handles JWTs, going by its name/);
  assert.doesNotMatch(out, /@entities/);
});
