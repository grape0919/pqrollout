// Each case reproduces a pattern seen in a real repository during the trial
// (see fixtures/gold/public-repos.json), reduced to a few lines.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { analyzeFile, type Site } from '../src/detect/analyze.ts';
import { isTestFile } from '../src/detect/project.ts';

const one = (code: string, globals?: Map<string, string[]>): Site => {
  const { sites } = analyzeFile('x.ts', code, globals);
  assert.equal(sites.length, 1, `expected one site, got ${sites.length}`);
  return sites[0]!;
};
const algs = (s: Site) => (s.algorithms.kind === 'literal' ? s.algorithms.values : s.algorithms.kind);

test('jsonwebtoken.verify with a literal allowlist', () => {
  const s = one(`import jwt from 'jsonwebtoken';
    jwt.verify(token, secret, { algorithms: ['HS256'] });`);
  assert.deepEqual(algs(s), ['HS256']);
  assert.equal(s.key, 'secret');
  assert.equal(s.role, 'verify');
});

test('jsonwebtoken.verify without options has no allowlist', () => {
  const s = one(`const jwt = require('jsonwebtoken');
    module.exports = (t, publicKeyPem) => jwt.verify(t, publicKeyPem);`);
  assert.equal(algs(s), 'absent');
  assert.equal(s.key, 'public-key');
});

test('a key from getSecret() counts as a shared secret', () => {
  const s = one(`import jwt from 'jsonwebtoken';
    jwt.sign(payload, getSecret(), { expiresIn: 60, issuer: 'x' });`);
  assert.equal(s.key, 'secret');
  assert.equal(s.role, 'sign');
});

test('spread options followed by a literal allowlist are still readable', () => {
  const s = one(`import jwt from 'jsonwebtoken';
    jwt.verify(t, k, { ...options, algorithms: ['ES256'] });`);
  assert.deepEqual(algs(s), ['ES256']);
});

test('options passed as a variable from elsewhere are reported as unreadable', () => {
  const s = one(`import jwt from 'jsonwebtoken';
    export const f = (t, secretString, optionsObject) => jwt.verify(t, secretString, optionsObject);`);
  assert.equal(algs(s), 'unresolved');
});

test('an allowlist entry that is a runtime value is unreadable', () => {
  const s = one(`import { jwtVerify } from 'jose';
    export const f = (t, key, algorithm) => jwtVerify(t, key, { algorithms: [algorithm] });`);
  assert.equal(algs(s), 'unresolved');
});

test('constants from another file are resolved by name, including spreads', () => {
  const globals = new Map([['SUPPORTED', ['HS256', 'ES256']]]);
  const s = one(
    `import { Strategy } from 'passport-jwt';
     import { PassportStrategy } from '@nestjs/passport';
     export class S extends PassportStrategy(Strategy) {
       constructor(secretOrKeyProvider) {
         super({ jwtFromRequest: x(), algorithms: [...SUPPORTED], secretOrKeyProvider });
       }
     }`,
    globals,
  );
  assert.deepEqual(algs(s), ['HS256', 'ES256']);
  assert.equal(s.key, 'jwks');
});

test('a same-file constant is followed', () => {
  const s = one(`import { SignJWT } from 'jose';
    const alg = 'HS256';
    export const f = (d, secret) => new SignJWT(d).setProtectedHeader({ alg }).sign(secret);`);
  assert.deepEqual(algs(s), ['HS256']);
  assert.equal(s.role, 'sign');
});

test('passport-jwt options held in a variable are followed', () => {
  const s = one(`const { Strategy: JwtStrategy, ExtractJwt } = require('passport-jwt');
    const jwtOptions = { secretOrKey: config.jwt.secret, jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken() };
    const jwtStrategy = new JwtStrategy(jwtOptions, verify);`);
  assert.equal(algs(s), 'absent');
  assert.equal(s.key, 'secret');
});

test('NestJS: empty JwtModule.register({}) carries no information', () => {
  const s = one(`import { JwtModule } from '@nestjs/jwt';
    export const imports = [JwtModule.register({})];`);
  assert.equal(algs(s), 'not-applicable');
});

test('NestJS: JwtModule imported under another name is still found', () => {
  const s = one(`import { JwtModule as NestJwtModule } from '@nestjs/jwt';
    export const m = NestJwtModule.registerAsync({
      useFactory: () => ({ secret: appSecret, verifyOptions: { algorithms: ['HS256', 'ES256'] } }),
    });`);
  assert.deepEqual(algs(s), ['HS256', 'ES256']);
});

test('NestJS: a per-call secret without an algorithm is not "inherited"', () => {
  const s = one(`import { JwtService } from '@nestjs/jwt';
    export class A { constructor(private jwtService: JwtService) {}
      f(t) { return this.jwtService.verifyAsync(t, { secret: this.cfg.get('auth.secret') }); } }`);
  assert.equal(algs(s), 'absent');
  assert.equal(s.key, 'secret');
});

test('NestJS: a call with no options inherits the module configuration', () => {
  const s = one(`import { JwtService } from '@nestjs/jwt';
    export class A { constructor(private jwtService: JwtService) {}
      f(p) { return this.jwtService.signAsync(p); } }`);
  assert.equal(algs(s), 'inherited');
});

test('express-oauth2-jwt-bearer auth() is a JWKS verifier unless given a secret', () => {
  const rs = one(`const { auth } = require('express-oauth2-jwt-bearer');
    const checkJwt = auth({ audience: a, issuerBaseURL: b });`);
  assert.equal(rs.key, 'jwks');
  const hs = one(`const { auth } = require('express-oauth2-jwt-bearer');
    const checkJwt = auth({ audience: a, issuerBaseURL: b, secret: s, tokenSigningAlg: 'HS256' });`);
  assert.deepEqual(algs(hs), ['HS256']);
  assert.equal(hs.key, 'secret');
});

test('cookies: a token written to and read from a cookie is noticed; a csrf cookie is not', () => {
  const { cookies } = analyzeFile(
    'x.ts',
    `export function a(res, idToken) { res.cookie('session', idToken, { httpOnly: true }); }
     export function b(req) { return req.cookies.session; }
     export function c(res, v) { res.cookie('csrf', v); }`,
  );
  assert.deepEqual(cookies.map((c) => `${c.action}:${c.name}`), ['set:session', 'read:session']);
});

test('test infrastructure paths are recognised', () => {
  for (const p of ['src/a.spec.ts', 'test/x.ts', 'packages/e2e-auth-server/auth-server.ts', 'e2e/x.ts', '__mocks__/y.js', 'packages/integration-tests/src/helpers/license.ts']) {
    assert.equal(isTestFile(p), true, p);
  }
  for (const p of ['src/auth/jwt.strategy.ts', 'src/latest/x.ts', 'src/contest/y.ts', 'sample/19-auth-jwt/src/a.ts']) {
    assert.equal(isTestFile(p), false, p);
  }
});

test('sample app: every planted problem is reported', () => {
  const out = execFileSync(process.execPath, ['src/detect/cli.ts', 'fixtures/sample-app', '--json'], { encoding: 'utf8' });
  const { findings, summary } = JSON.parse(out);
  const has = (rule: string, where: string) =>
    findings.some((f: { rule: string; where: string }) => f.rule === rule && f.where.includes(where));
  assert.ok(has('verifier-cannot-accept-ml-dsa', 'jsonwebtoken@'));
  assert.ok(has('verifier-cannot-accept-ml-dsa', 'jwks-rsa@'));
  assert.ok(has('verifier-cannot-accept-ml-dsa', 'passport-jwt@'));
  assert.ok(has('verifier-cannot-accept-ml-dsa', 'jose@5'));
  assert.ok(has('runtime-lacks-ml-dsa', '.nvmrc'));
  assert.ok(has('no-algorithm-allowlist', 'verify-webhook.ts'));
  assert.ok(has('no-algorithm-allowlist', 'verify-partner.ts'));
  assert.ok(has('algorithms-not-readable', 'jwt.strategy.ts'));
  assert.ok(has('classical-verifier', 'verify-service-token.ts'));
  assert.ok(has('token-in-cookie', 'session.ts'));
  assert.match(summary.verdict, /Not ready/);
});
