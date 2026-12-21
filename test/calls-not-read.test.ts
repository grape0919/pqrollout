// A library that signs or verifies tokens itself, in calls the detector does not read, is
// reported instead of passing unnoticed (brocoders/nestjs-boilerplate verifies Google ID
// tokens with google-auth-library and was reported as "HMAC only").
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { analyzeFile } from '../src/detect/analyze.ts';

function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-notread-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
type Out = {
  summary: { verdict: string };
  findings: { rule: string; level: string; where: string; message: string }[];
  gate?: { passed: boolean; unverified: { where: string; reason: string }[] };
};
const check = (root: string, ...extra: string[]) =>
  JSON.parse(spawnSync(process.execPath, ['src/detect/cli.ts', root, '--json', ...extra], { encoding: 'utf8' }).stdout) as Out;

const HMAC = "import jwt from 'jsonwebtoken';\nexport const s = (p: object, secret: string) => jwt.sign(p, secret, { algorithm: 'HS256' });\n";
const GOOGLE = "import { OAuth2Client } from 'google-auth-library';\nconst google = new OAuth2Client();\nexport const login = (idToken: string, aud: string) => google.verifyIdToken({ idToken, audience: aud });\n";

test('brocoders: HMAC sessions plus Google ID tokens verified by google-auth-library', () => {
  const out = check(
    repo({
      'package.json': { name: 'svc', dependencies: { jsonwebtoken: '^9.0.3', 'google-auth-library': '^9.15.0' } },
      'src/auth/session.ts': HMAC,
      'src/auth-google/service.ts': GOOGLE,
    }),
    '--stage',
    'accept-new',
  );
  assert.match(out.summary.verdict, /^Only HMAC \(shared-secret\) JWTs were found\./);
  assert.match(out.summary.verdict, /google-auth-library also signs or verifies tokens in calls that are not read; this verdict does not cover it\.$/);
  const f = out.findings.filter((x) => x.rule === 'library-calls-not-read');
  assert.deepEqual(f.map((x) => [x.where, x.level]), [['src/auth-google/service.ts', 'warning']]);
  assert.match(f[0]!.message, /verifies Google ID tokens/);
  assert.deepEqual(out.gate!.unverified.map((u) => u.where), ['src/auth-google/service.ts']);
});

test('only such a library: no call site read, readiness not established', () => {
  const out = check(
    repo({
      'package.json': { name: 'svc', dependencies: { 'google-auth-library': '^9.15.0', oauth4webapi: '^3.0.0' } },
      'src/a.ts': GOOGLE,
      'src/b.ts': "import * as oauth from 'oauth4webapi';\nexport const v = (as: oauth.AuthorizationServer, c: oauth.Client, r: Response) => oauth.processAuthorizationCodeResponse(as, c, r);\n",
    }),
  );
  assert.equal(out.summary.verdict, 'No call site the detector reads was found, but google-auth-library, oauth4webapi sign or verify tokens in calls that are not read. Readiness is not established.');
});

test('a type-only import is not a use', () => {
  const a = analyzeFile(
    'x.ts',
    "import type { oauthProvider } from '@better-auth/oauth-provider';\nimport { type JWK } from 'jose';\nimport { type JWTPayload, jwtVerify } from 'jose';\nexport type P = typeof oauthProvider;\n",
  );
  assert.deepEqual([...a.libraries].sort(), ['@better-auth/oauth-provider', 'jose']);
  assert.deepEqual([...a.valueImports], ['jose']);
  const out = check(
    repo({
      'package.json': { name: 'svc', dependencies: { '@better-auth/oauth-provider': '^1.0.0' } },
      'src/t.ts': "import type { oauthProvider } from '@better-auth/oauth-provider';\nexport type P = typeof oauthProvider;\n",
    }),
  );
  assert.deepEqual(out.findings.filter((x) => x.rule === 'library-calls-not-read'), []);
});

test('libraries whose calls are read, and key sources, are not reported as not read', () => {
  const out = check(
    repo({
      'package.json': { name: 'svc', dependencies: { jsonwebtoken: '^9.0.3', 'jwks-rsa': '^3.1.0', jose: '^6.2.0' } },
      'src/a.ts': "import jwt from 'jsonwebtoken';\nimport jwksClient from 'jwks-rsa';\nconst c = jwksClient({ jwksUri: 'https://i.example/jwks' });\nexport const v = (t: string, k: string) => jwt.verify(t, k, { algorithms: ['RS256'] });\nexport { c };\n",
      'src/b.ts': "import { jwtVerify } from 'jose';\nexport const w = (t: string, k: CryptoKey) => jwtVerify(t, k, { algorithms: ['ES256'] });\n",
    }),
  );
  assert.deepEqual(out.findings.filter((x) => x.rule === 'library-calls-not-read'), []);
  assert.doesNotMatch(out.summary.verdict, /not read/);
});

test('per package: the gate of a package that does not use the library does not list it', () => {
  const root = repo({
    'package.json': { name: 'mono', private: true },
    'packages/api/package.json': { name: 'api', dependencies: { jsonwebtoken: '^9.0.3' } },
    'packages/api/src/s.ts': HMAC,
    'packages/web/package.json': { name: 'web', dependencies: { 'google-auth-library': '^9.15.0' } },
    'packages/web/src/g.ts': GOOGLE,
  });
  assert.deepEqual(check(root, '--stage', 'accept-new', '--package', 'packages/api').gate!.unverified, []);
  assert.deepEqual(check(root, '--stage', 'accept-new', '--package', 'packages/web').gate!.unverified.map((u) => u.where), ['packages/web/src/g.ts']);
});

test('n8n and medusa: a library loaded with require or import() in other shapes is a use', () => {
  const uses = (text: string) => [...analyzeFile('x.ts', text).valueImports];
  assert.deepEqual(uses("export function f() {\n  const { GoogleAuth } = require('google-auth-library') as typeof import('google-auth-library');\n  return new GoogleAuth();\n}\n"), ['google-auth-library']);
  assert.deepEqual(uses("type OAuth = typeof import('oauth4webapi');\nlet oauth: OAuth | undefined;\nexport const load = () => (oauth ??= require('oauth4webapi') as OAuth);\n"), ['oauth4webapi']);
  assert.deepEqual(uses("export const load = async () => (await import('oauth4webapi')).discoveryRequest;\n"), ['oauth4webapi']);
  // A type query alone is not a load.
  assert.deepEqual(uses("type OAuth = typeof import('oauth4webapi');\nexport type X = OAuth;\n"), []);
});
