// Patterns the detector got wrong on a fourth set of repositories it had never seen
// (results/heldout-4.md), reduced to a few lines each.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { analyzeFile } from '../src/detect/analyze.ts';
import { libraryOf } from '../src/detect/capabilities.ts';

const sitesOf = (text: string) =>
  analyzeFile('src/x.ts', text).sites.map((s) => [s.api, s.key, s.algorithms.kind === 'literal' ? s.algorithms.values.join('+') : s.algorithms.kind]);

function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-heldout4-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
type Out = { summary: { verdict: string; byClass: Record<string, number> }; findings: { rule: string; level: string; where: string }[]; runtime: { source: string }[] };
const check = (root: string) => JSON.parse(spawnSync(process.execPath, ['src/detect/cli.ts', root, '--json'], { encoding: 'utf8' }).stdout) as Out;

// ---- cal.com: a shared secret under another name ----
test('cal.com: an encryption key, and a local named secretKey read from the environment, are secrets', () => {
  assert.deepEqual(
    sitesOf(`import jwt from 'jsonwebtoken';
export const a = (t: string) => jwt.verify(t, process.env.CALENDSO_ENCRYPTION_KEY || '');
export const b = (t: string, config: { get(k: string): string }) => {
  const encryptionKey = config.get('CALENDSO_ENCRYPTION_KEY');
  return jwt.verify(t, encryptionKey);
};
export const c = (t: string) => {
  const secretKey = process.env.CALENDSO_ENCRYPTION_KEY;
  return jwt.verify(t, secretKey!);
};
`),
    [
      ['jsonwebtoken.verify', 'secret', 'absent'],
      ['jsonwebtoken.verify', 'secret', 'absent'],
      ['jsonwebtoken.verify', 'secret', 'absent'],
    ],
  );
});

test('the name does not override what is plainly a public key', () => {
  assert.deepEqual(
    sitesOf(`import jwt from 'jsonwebtoken';
export const a = (t: string) => { const publicKey = process.env.JWT_PUBLIC_KEY!; return jwt.verify(t, publicKey); };
export const b = (t: string) => { const key = process.env.JWT_PUBLIC_KEY!; return jwt.verify(t, key); };
`).map((s) => s[1]),
    ['public-key', 'public-key'],
  );
});

test('cal.com end to end: only shared secrets, so only HMAC', () => {
  const out = check(
    repo({
      'package.json': { name: 'api', dependencies: { jsonwebtoken: '^9.0.0' } },
      'src/oauth.ts': "import jwt from 'jsonwebtoken';\nexport const v = (t: string) => { const secretKey = process.env.CALENDSO_ENCRYPTION_KEY; return jwt.verify(t, secretKey!); };\nexport const s = (p: object) => jwt.sign(p, process.env.CALENDSO_ENCRYPTION_KEY!, { expiresIn: '1h' });\n",
    }),
  );
  assert.match(out.summary.verdict, /^Only HMAC/);
  assert.equal(out.findings.filter((f) => f.level === 'blocker').length, 0);
});

// ---- Budibase: a database image built on node ----
test('Budibase: an image that never runs Node.js code does not pin the services', () => {
  const base = {
    'package.json': { name: 'mono', private: true, workspaces: ['packages/*'] },
    'packages/server/package.json': { name: 'server', dependencies: { jose: '^6.2.0' } },
    'packages/server/src/v.ts': "import { jwtVerify, createRemoteJWKSet } from 'jose';\nconst jwks = createRemoteJWKSet(new URL('https://i.example/jwks'));\nexport const v = (t: string) => jwtVerify(t, jwks, { algorithms: ['RS256', 'ML-DSA-65'] });\n",
    'hosting/single/Dockerfile': 'FROM node:26.15.0-bookworm-slim\nCOPY packages ./packages\nRUN yarn install --production\nCMD ["node", "packages/server/dist/index.js"]\n',
  };
  const couch = 'FROM node:22.23.5-slim AS base\nRUN npm install -g pm2\nRUN apt-get update && apt-get install -y couchdb\nCOPY docker-entrypoint.sh /usr/local/bin\nENTRYPOINT ["tini", "--", "/docker-entrypoint.sh"]\nCMD ["/opt/couchdb/bin/couchdb"]\n';
  const out = check(repo({ ...base, 'hosting/couchdb/Dockerfile': couch }));
  assert.deepEqual(out.runtime.map((h) => h.source), ['hosting/single/Dockerfile']);
  assert.equal(out.findings.filter((f) => f.rule === 'runtime-lacks-ml-dsa').length, 0);
  // The same image running the application's code still counts.
  const app = check(repo({ ...base, 'hosting/worker/Dockerfile': 'FROM node:22.23.5-slim\nCOPY packages ./packages\nCMD ["node", "packages/server/dist/worker.js"]\n' }));
  assert.equal(app.findings.find((f) => f.rule === 'runtime-lacks-ml-dsa')?.level, 'blocker');
});

// ---- nocodb: a NestJS passport-jwt strategy whose options come from elsewhere ----
test('nocodb: a strategy class extending PassportStrategy(Strategy) is a verifier', () => {
  const sites = analyzeFile(
    'src/strategies/jwt.strategy.ts',
    `import { Injectable } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { Strategy } from 'passport-jwt';
@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy) {
  constructor(options: object) {
    super({ expiresIn: '10h', ...options });
  }
}
`,
  ).sites;
  assert.deepEqual(sites.map((s) => [s.api, s.line, s.algorithms.kind]), [['passport-jwt Strategy', 7, 'unresolved']]);
  assert.equal(sites[0]!.algorithms.kind === 'unresolved' && sites[0]!.algorithms.source, 'caller');
});

test('a namespace import of passport-jwt, and a super() in a class that is not a passport-jwt strategy', () => {
  const ns = analyzeFile('a.ts', "import * as pj from 'passport-jwt';\nimport { PassportStrategy } from '@nestjs/passport';\nexport class S extends PassportStrategy(pj.Strategy, 'jwt') { constructor(o: object) { super(o); } }\n").sites;
  assert.equal(ns.length, 1);
  const other = analyzeFile('b.ts', "import { ExtractJwt } from 'passport-jwt';\nimport { PassportStrategy } from '@nestjs/passport';\nimport { Strategy } from 'passport-local';\nexport class L extends PassportStrategy(Strategy) { constructor() { super({ usernameField: 'email' }); } }\nexport const x = ExtractJwt.fromAuthHeaderAsBearerToken();\n").sites;
  assert.deepEqual(other, []);
});

// ---- novu: libraries that were on no list, and a browser client that was ----
test('novu: cloudflare-worker-jwt and Clerk on the server are recognised; browser clients are not', () => {
  assert.equal(libraryOf('@tsndr/cloudflare-worker-jwt'), '@tsndr/cloudflare-worker-jwt');
  assert.equal(libraryOf('@clerk/nextjs/server'), '@clerk/nextjs');
  assert.equal(libraryOf('@clerk/nextjs'), undefined);
  assert.equal(libraryOf('@clerk/nextjs/webhooks'), undefined);
  assert.equal(libraryOf('better-auth/react'), undefined);
  assert.equal(libraryOf('better-auth/client/plugins'), undefined);
  assert.equal(libraryOf('better-auth'), 'better-auth');
  assert.equal(libraryOf('better-auth/plugins'), 'better-auth');
  assert.equal(libraryOf('next-auth/react'), undefined);
  assert.equal(libraryOf('next-auth/jwt'), 'next-auth');
  assert.equal(libraryOf('jose/jwt/verify'), 'jose');
});

test('novu end to end: a worker verifying with cloudflare-worker-jwt is reported', () => {
  const out = check(
    repo({
      'package.json': { name: 'socket', dependencies: { '@tsndr/cloudflare-worker-jwt': '^3.1.0' } },
      'src/session.ts': "import jwt from '@tsndr/cloudflare-worker-jwt';\nexport const v = (t: string, key: CryptoKey, algorithm: string) => jwt.verify(t, key, { algorithm });\n",
      'src/client.ts': "import { createAuthClient } from 'better-auth/react';\nexport const auth = createAuthClient({ baseURL: '/api' });\n",
    }),
  );
  const notRead = out.findings.filter((f) => f.rule === 'library-calls-not-read').map((f) => f.where);
  assert.deepEqual(notRead, ['src/session.ts']);
});

test('what counts as an image that runs the project\'s Node.js code', () => {
  const pinned = (dockerfile: string) =>
    check(repo({ 'package.json': { name: 'app', dependencies: { jose: '^6.2.0' } }, 'src/v.ts': "import { jwtVerify } from 'jose';\nexport const v = (t: string, k: CryptoKey) => jwtVerify(t, k, { algorithms: ['ES256'] });\n", Dockerfile: dockerfile })).runtime.length;
  assert.equal(pinned('FROM node:22\nWORKDIR /app\nCOPY package*.json ./\nRUN npm ci\nCOPY . .\n'), 1);
  assert.equal(pinned('FROM node:22\nCOPY package*.json ./\n'), 1);
  assert.equal(pinned('FROM node:22 AS build\nRUN yarn build\n'), 1);
  assert.equal(pinned('FROM node:22\nCMD node server\n'), 1);
  assert.equal(pinned('FROM node:22\n# node-gyp needs python\nRUN npm install -g pm2 && apt-get install -y python3\nCMD ["pm2-runtime", "start", "ecosystem.config"]\n'), 0);
});
