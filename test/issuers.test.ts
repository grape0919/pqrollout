// Recognising whose tokens a site handles. Patterns are reduced from
// twentyhq/twenty and logto-io/logto.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, cpSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeFile } from '../src/detect/analyze.ts';
import { externalIssuerOf, globToRegExp } from '../src/detect/issuers.ts';

const site = (code: string, file = 'src/x.ts') => {
  const { sites } = analyzeFile(file, code);
  assert.equal(sites.length, 1);
  return sites[0]!;
};

test('issuer given as a literal URL', () => {
  const s = site(`import { jwtVerify, createRemoteJWKSet } from 'jose';
    export const f = (t, jwksUri) => jwtVerify(t, createRemoteJWKSet(new URL(jwksUri)), {
      issuer: ['https://accounts.google.com', 'accounts.google.com'], audience: a });`);
  assert.equal(externalIssuerOf(s)?.name, 'Google');
});

test('issuer given as an imported constant is recognised by its name', () => {
  const s = site(`import { jwtVerify } from 'jose';
    import { TEAMS_BOT_CONNECTOR_ISSUER } from './constants';
    export const f = (t, key) => jwtVerify(t, key, { issuer: TEAMS_BOT_CONNECTOR_ISSUER, algorithms: ['RS256'] });`);
  const ext = externalIssuerOf(s);
  assert.equal(ext?.name, 'Microsoft');
  assert.match(ext!.basis, /TEAMS_BOT_CONNECTOR_ISSUER/);
});

test('JWKS address inside the call', () => {
  const s = site(`import { jwtVerify, createRemoteJWKSet } from 'jose';
    const keys = createRemoteJWKSet(new URL('https://www.googleapis.com/oauth2/v3/certs'));
    export const f = (t) => jwtVerify(t, keys, { algorithms: ['RS256'] });`);
  assert.equal(externalIssuerOf(s)?.name, 'Google');
});

test('a signer with no issuer option, in a file that only talks to one provider', () => {
  const s = site(`import { SignJWT } from 'jose';
    const TOKEN_URL = 'https://oauth2.googleapis.com/token';
    export const f = (key) => new SignJWT({ scope }).setProtectedHeader({ alg: 'RS256' }).sign(key);`);
  assert.equal(externalIssuerOf(s)?.name, 'Google');
});

test("the project's own issuer stays internal", () => {
  const own = site(`import { jwtVerify } from 'jose';
    export const f = (t, jwks) => jwtVerify(t, jwks, { issuer: 'https://issuer.example', algorithms: ['RS256'] });`);
  assert.equal(externalIssuerOf(own), undefined);
  const configured = site(`import { jwtVerify } from 'jose';
    export const f = (t, jwks) => jwtVerify(t, jwks, { issuer: config.issuer, algorithms: ['RS256'] });`);
  assert.equal(externalIssuerOf(configured), undefined);
});

test('the file path alone never makes a site external', () => {
  const s = site(
    `import { jwtVerify } from 'jose';
     export const f = (t, jwks, issuer) => jwtVerify(t, jwks, { audience: a });`,
    'packages/connector-apple/src/index.ts',
  );
  assert.equal(externalIssuerOf(s), undefined);
});

test('configuration can mark paths external or force them internal', () => {
  const s = site(`import { jwtVerify } from 'jose';
    export const f = (t, jwks) => jwtVerify(t, jwks, { issuer: GOOGLE_ISSUER });`, 'src/partners/acme/verify.ts');
  assert.equal(externalIssuerOf(s, { external: [{ name: 'Acme', paths: ['src/partners/**'] }] })?.name, 'Acme');
  assert.equal(externalIssuerOf(s, { internal: ['src/partners/**'] }), undefined);
});

test('glob matching', () => {
  assert.ok(globToRegExp('src/partners/**').test('src/partners/a/b.ts'));
  assert.ok(globToRegExp('**/*.strategy.ts').test('src/auth/jwt.strategy.ts'));
  assert.ok(!globToRegExp('src/*.ts').test('src/a/b.ts'));
});

test('gate: an external verifier is listed, not failed; the project file sets the stage', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pqr-'));
  cpSync('fixtures/stages/accept-new', dir, { recursive: true });
  writeFileSync(join(dir, 'src', 'google.ts'), `import { createRemoteJWKSet, jwtVerify } from 'jose';
const keys = createRemoteJWKSet(new URL('https://www.googleapis.com/oauth2/v3/certs'));
export const verifyGoogle = (t: string) => jwtVerify(t, keys, { issuer: 'https://accounts.google.com', algorithms: ['RS256'] });
`);
  writeFileSync(join(dir, 'src', 'partner.ts'), `import { createRemoteJWKSet, jwtVerify } from 'jose';
const keys = createRemoteJWKSet(new URL(process.env.PARTNER_JWKS!));
export const verifyPartner = (t: string) => jwtVerify(t, keys, { algorithms: ['ES256'] });
`);
  const run = () => {
    const r = spawnSync(process.execPath, ['src/detect/cli.ts', dir, '--json'], { encoding: 'utf8' });
    return { code: r.status, gate: JSON.parse(r.stdout).gate };
  };
  // No project file: no stage, so no gate.
  assert.equal(run().gate, undefined);

  writeFileSync(join(dir, 'pq-migration.json'), JSON.stringify({ stage: 'accept-new' }));
  const first = run();
  assert.equal(first.code, 1); // the partner verifier is still held to the stage
  assert.deepEqual(first.gate.violations.map((v: { where: string }) => v.where), ['src/partner.ts:3']);
  assert.deepEqual(first.gate.external.map((x: { issuer: string }) => x.issuer), ['Google']);

  writeFileSync(join(dir, 'pq-migration.json'), JSON.stringify({ stage: 'accept-new', external: [{ name: 'Partner', paths: ['src/partner.ts'] }] }));
  const second = run();
  assert.equal(second.code, 0);
  assert.deepEqual(second.gate.external.map((x: { issuer: string }) => x.issuer).sort(), ['Google', 'Partner']);
});

// ---- signers for another party (n8n-io/n8n, results/heldout-2.md) ----
test("a signer's own iss does not hide who receives the token", () => {
  // GitHub App: iss is the app id; the file talks only to GitHub.
  const s = site(`import jwt from 'jsonwebtoken';
    const server = 'https://api.github.com';
    export const f = (c, privateKey) => jwt.sign({ iat: 1, exp: 2, iss: c.appId }, privateKey, { algorithm: 'RS256' });`);
  assert.equal(s.issuer, 'c.appId');
  const ext = externalIssuerOf(s);
  assert.equal(ext?.name, 'GitHub');
  assert.match(ext!.basis, /every URL in the file/);
});

test("a signer whose iss merely mentions a provider is not external on that alone", () => {
  const s = site(`import jwt from 'jsonwebtoken';
    export const f = (githubAppId, privateKey) => jwt.sign({ iss: githubAppId }, privateKey, { algorithm: 'RS256' });`);
  assert.equal(externalIssuerOf(s), undefined);
});

test('a signer in a file that talks to Salesforce only', () => {
  const s = site(`import jwt from 'jsonwebtoken';
    const url = (sandbox) => (sandbox ? 'https://test.salesforce.com' : 'https://login.salesforce.com');
    export const f = (c, privateKey) => jwt.sign({ iss: c.clientId, sub: c.username, aud: url(c.sandbox) }, privateKey, { algorithm: 'RS256' });`);
  assert.equal(externalIssuerOf(s)?.name, 'Salesforce');
});

test('a signer in a file with URLs of two parties stays internal', () => {
  const s = site(`import jwt from 'jsonwebtoken';
    const a = 'https://login.salesforce.com'; const b = 'https://api.example.com';
    export const f = (c, privateKey) => jwt.sign({ iss: c.clientId }, privateKey, { algorithm: 'RS256' });`);
  assert.equal(externalIssuerOf(s), undefined);
});

test("a verifier's issuer still decides, and still blocks the file-URL fallback", () => {
  const s = site(`import { jwtVerify } from 'jose';
    const docs = 'https://api.github.com';
    export const f = (t, key, cfg) => jwtVerify(t, key, { issuer: cfg.ownIssuer, algorithms: ['RS256'] });`);
  assert.equal(externalIssuerOf(s), undefined);
});
