// Patterns the detector got wrong on a fifth set of repositories it had never seen
// (results/heldout-5.md), reduced to a few lines each.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { analyzeFile } from '../src/detect/analyze.ts';
import { externalIssuerOf } from '../src/detect/issuers.ts';
import { isTestFile } from '../src/detect/project.ts';

const sitesOf = (text: string) =>
  analyzeFile('src/x.ts', text).sites.map((s) => [s.api, s.role, s.key, s.algorithms.kind === 'literal' ? s.algorithms.values.join('+') : s.algorithms.kind]);

function repo(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'pqrollout-heldout5-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return root;
}
type Out = {
  summary: { verdict: string; byClass: Record<string, number> };
  findings: { rule: string; level: string; where: string; message: string }[];
  sites: { file: string; line: number; api: string }[];
};
const check = (root: string, ...args: string[]) => {
  const r = spawnSync(process.execPath, ['src/detect/cli.ts', root, '--json', ...args], { encoding: 'utf8' });
  return JSON.parse(r.stdout) as Out & { gate?: { passed: boolean; unverified: { where: string; reason: string }[]; external: { issuer: string }[] } };
};

// ---- formbricks: a stand-in identity provider for an integration test ----
const PROVIDER =
  "import { SignJWT } from 'jose';\nexport const idToken = (key: CryptoKey) => new SignJWT({ sub: 'u' }).setProtectedHeader({ alg: 'RS256' }).sign(key);\n";
const WEB = { name: 'web', dependencies: { jose: '^6.2.0' } };

test('formbricks: a file under integration/ that only tests import is test code', () => {
  const out = check(
    repo({
      'package.json': WEB,
      'integration/oidc-provider.ts': PROVIDER,
      'lib/sso/sign-in.integration.test.ts': "import { idToken } from '@/integration/oidc-provider';\nidToken;\n",
    }),
  );
  assert.deepEqual(out.sites, []);
  const note = out.findings.find((f) => f.rule === 'test-support-skipped');
  assert.equal(note?.where, 'integration/oidc-provider.ts');
  assert.equal(note?.level, 'info');
});

test('the same file is production code when production code imports it, or nothing does', () => {
  const imported = check(
    repo({
      'package.json': WEB,
      'integration/oidc-provider.ts': PROVIDER,
      'lib/sso/sign-in.integration.test.ts': "import { idToken } from '../../integration/oidc-provider';\nidToken;\n",
      'lib/sso/route.ts': "import { idToken } from '../../integration/oidc-provider.js';\nexport { idToken };\n",
    }),
  );
  assert.equal(imported.sites.length, 1);
  const alone = check(repo({ 'package.json': WEB, 'integration/oidc-provider.ts': PROVIDER }));
  assert.equal(alone.sites.length, 1);
  // A Svelte or Vue component that imports it is production code too.
  const component = check(
    repo({
      'package.json': WEB,
      'integration/oidc-provider.ts': PROVIDER,
      'lib/sso/sign-in.integration.test.ts': "import { idToken } from '../../integration/oidc-provider';\nidToken;\n",
      'lib/sso/SignIn.svelte': "<script lang=\"ts\">\n  import { idToken } from '../../integration/oidc-provider';\n</script>\n",
    }),
  );
  assert.equal(component.sites.length, 1);
  // Outside a directory named like test support, importers alone decide nothing.
  const lib = check(
    repo({
      'package.json': WEB,
      'lib/oidc-provider.ts': PROVIDER,
      'lib/oidc-provider.test.ts': "import { idToken } from './oidc-provider';\nidToken;\n",
    }),
  );
  assert.equal(lib.sites.length, 1);
});

test('a test-utils or test-helpers file is test code', () => {
  assert.ok(isTestFile('apps/web/modules/auth/lib/mcp-oauth-dcr-test-utils.ts'));
  assert.ok(isTestFile('src/testHelpers.ts'));
  assert.ok(!isTestFile('src/utils.ts'));
  assert.ok(!isTestFile('src/contest-utils.ts'));
});

// ---- parse-server: Facebook's tokens ----
test("parse-server: a verifier of Facebook's tokens waits on Facebook", () => {
  const [site] = analyzeFile(
    'src/Adapters/Auth/facebook.js',
    "const jwt = require('jsonwebtoken');\nconst TOKEN_ISSUER = 'https://www.facebook.com';\nconst jwksUri = 'https://graph.facebook.com/oauth/jwks';\nexports.v = (t, key) => jwt.verify(t, key.publicKey, { algorithms: ['RS256'] });\n",
  ).sites;
  assert.equal(externalIssuerOf(site!)?.name, 'Facebook');
});

// ---- ToolJet: names imported only for types ----
test('ToolJet: names used only in types are not a use of the library', () => {
  const types = analyzeFile(
    'src/types.ts',
    "import { ClientMetadata } from 'openid-client';\nimport { UserinfoResponse } from 'openid-client';\nexport interface C { meta: ClientMetadata; info: UserinfoResponse }\nexport type M = ClientMetadata['client_id'];\n",
  );
  assert.deepEqual([...types.valueImports], []);
  const value = analyzeFile('src/main.ts', "import { custom } from 'openid-client';\ncustom.setHttpOptionsDefaults({ timeout: 5000 });\n");
  assert.deepEqual([...value.valueImports], ['openid-client']);
  const both = analyzeFile('src/c.ts', "import { Issuer } from 'openid-client';\nexport let i: Issuer;\nexport const d = () => Issuer.discover('https://i.example');\n");
  assert.deepEqual([...both.valueImports], ['openid-client']);
});

// ---- AFFiNE: JWT work in a Rust native module ----
test('AFFiNE: a Rust crate that depends on a JWT library is named, and the verdict says it is not covered', () => {
  const cargo = '[package]\nname = "affine_server_native"\n\n[dependencies]\nserde = "1"\njsonwebtoken = { version = "10", features = ["aws_lc_rs"] }\n\n[dev-dependencies]\njwt-simple = "0.12"\n';
  const out = check(
    repo({
      'package.json': { name: 'server', dependencies: { 'google-auth-library': '^10.0.0' } },
      'src/vertex.ts': "import { GoogleAuth } from 'google-auth-library';\nexport const auth = new GoogleAuth();\n",
      'native/package.json': { name: 'native' },
      'native/Cargo.toml': cargo,
      'native/tests/Cargo.toml': '[dependencies]\njsonwebtoken = "10"\n',
    }),
    '--stage',
    'accept-new',
  );
  const rust = out.findings.filter((f) => f.rule === 'jwt-outside-javascript');
  assert.deepEqual(rust.map((f) => [f.where, f.level]), [['native/Cargo.toml', 'warning']]);
  assert.match(rust[0]!.message, /depends on jsonwebtoken, a JWT library/);
  assert.match(out.summary.verdict, /Rust code \(native\/Cargo\.toml\) also depends on a JWT library and is not read/);
  assert.ok(out.gate?.unverified.some((u) => u.where === 'native/Cargo.toml'));
});

test('a repository with Rust JWT code and nothing in JavaScript is not "no JWT handling"', () => {
  const out = check(repo({ 'package.json': { name: 'app' }, 'core/Cargo.toml': '[dependencies.josekit]\nversion = "0.10"\n' }));
  assert.match(out.summary.verdict, /^No JWT handling found in the JavaScript or TypeScript sources, but Rust code/);
});

// ---- formbricks: a key named like a secret, with options from the caller ----
// Considered and rejected: reading these as HMAC from the key's name. Helpers like this take
// a PEM key under the same name elsewhere (n8n's JWT node, directus's JWT operation), and
// jsonwebtoken reads a string key as a private key before it falls back to a secret.
test('formbricks: a key named like a secret does not settle the algorithm when the options are not read', () => {
  const out = check(
    repo({
      'package.json': { name: 'web', dependencies: { jsonwebtoken: '^9.0.0' } },
      'lib/jwt.ts':
        "import jwt from 'jsonwebtoken';\nconst authSecret = process.env.NEXTAUTH_SECRET!;\nexport const createToken = (id: string, options: object = {}) => {\n  const { purpose, ...jwtOptions } = options as { purpose?: string };\n  return jwt.sign({ id, purpose }, authSecret, jwtOptions);\n};\n",
    }),
  );
  assert.equal(out.summary.byClass.unresolved, 1);
  assert.ok(out.findings.some((f) => f.rule === 'algorithms-not-readable' && f.where === 'lib/jwt.ts:5'));
});

// ---- formbricks: better-auth's jwt plugin ----
test("formbricks: better-auth's jwt plugin is read as a signer, EdDSA unless keyPairConfig.alg says otherwise", () => {
  assert.deepEqual(
    sitesOf(`import { betterAuth } from 'better-auth';
import { jwt } from 'better-auth/plugins';
export const a = betterAuth({ plugins: [jwt({ disableSettingJwtHeader: true, jwt: { issuer: 'https://app.example' } })] });
export const b = betterAuth({ plugins: [jwt({ jwks: { keyPairConfig: { alg: 'ML-DSA-65' as never } } })] });
export const c = (o: object) => betterAuth({ plugins: [jwt(o)] });
`),
    [
      ['better-auth jwt plugin keyPairConfig.alg', 'sign', 'public-key', 'EdDSA'],
      ['better-auth jwt plugin keyPairConfig.alg', 'sign', 'public-key', 'ML-DSA-65'],
      ['better-auth jwt plugin keyPairConfig.alg', 'sign', 'public-key', 'unresolved'],
    ],
  );
});

test('jsonwebtoken used only with shared secrets is not a blocker beside a public-key signer', () => {
  const files = {
    'package.json': { name: 'web', dependencies: { jsonwebtoken: '9.0.3', 'better-auth': '1.7.31' } },
    'lib/auth.ts': "import { betterAuth } from 'better-auth';\nimport { jwt } from 'better-auth/plugins';\nexport const auth = betterAuth({ plugins: [jwt()] });\n",
    'lib/pin.ts': "import jwt from 'jsonwebtoken';\nexport const pin = (p: object) => jwt.sign(p, process.env.PIN_SECRET!, { algorithm: 'HS256' });\n",
  };
  const out = check(repo(files));
  const jsonwebtoken = out.findings.find((f) => f.rule === 'verifier-cannot-accept-ml-dsa' && f.where.startsWith('jsonwebtoken'));
  assert.equal(jsonwebtoken?.level, 'warning');
  assert.match(jsonwebtoken!.message, /every call of it that was read uses a shared secret/);
  // A call whose algorithms could not be read, with a key named like a secret, keeps readiness
  // open through its own warning instead of making the library a blocker.
  const open = check(
    repo({
      ...files,
      'lib/token.ts': "import jwt from 'jsonwebtoken';\nexport const t = (p: object, options: object) => jwt.sign(p, process.env.AUTH_SECRET!, options);\n",
    }),
  );
  const held = open.findings.find((f) => f.rule === 'verifier-cannot-accept-ml-dsa' && f.where.startsWith('jsonwebtoken'));
  assert.equal(held?.level, 'warning');
  assert.match(held!.message, /except where the algorithms could not be read .* \(lib\/token\.ts:2\); check that one\./);
  assert.match(open.summary.verdict, /^No blocker found, but the algorithms of some sites could not be read.*Readiness is not established/);
  // The same library verifying with a public key is in the way.
  const pub = check(
    repo({
      ...files,
      'lib/partner.ts': "import jwt from 'jsonwebtoken';\nexport const v = (t: string, publicKey: string) => jwt.verify(t, publicKey, { algorithms: ['RS256'] });\n",
    }),
  );
  assert.equal(pub.findings.find((f) => f.rule === 'verifier-cannot-accept-ml-dsa' && f.where.startsWith('jsonwebtoken'))?.level, 'blocker');
});
