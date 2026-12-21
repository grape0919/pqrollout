// Which jose releases handle ML-DSA-65? "jose v6" is not precise enough: the
// algorithm arrived partway through the 6.x line.
//
//   node src/harness/jose-versions.ts [version ...]
//
// Each release is fetched with "npm pack" into a temporary directory and
// imported from there, so the project's own jose is not involved. jose has no
// dependencies. Three checks per release, all against node:crypto:
//   sign    jose signs, node:crypto verifies
//   verify  node:crypto signs, jose verifies with the public key
//   jwks    node:crypto signs, jose verifies through a JWKS holding the AKP key
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, sign as nodeSign, verify as nodeVerify, type KeyObject } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const ALG = 'ML-DSA-65';
const KID = 'mldsa65';
// Last 6.0.x, first 6.1.x, and both sides of each point where the ML-DSA code changed shape.
const DEFAULT_VERSIONS = ['5.10.0', '6.0.0', '6.0.13', '6.1.0', '6.1.3', '6.2.0', '6.2.4', '6.2.5', '6.2.10', '6.2.11', '6.2.19', '6.3.0', '6.3.1'];
const versions = process.argv.slice(2).length ? process.argv.slice(2) : DEFAULT_VERSIONS;

let keys: { privateKey: KeyObject; publicKey: KeyObject } | undefined;
try {
  keys = generateKeyPairSync('ml-dsa-65');
} catch {
  // this runtime has no ML-DSA; every row will say so
}
const b64 = (x: object) => Buffer.from(JSON.stringify(x)).toString('base64url');
const claims = { sub: 'user-1', iss: 'https://issuer.test', aud: 'api://harness', exp: Math.floor(Date.now() / 1000) + 3600 };
const nodeToken = () => {
  const input = `${b64({ alg: ALG, kid: KID })}.${b64(claims)}`;
  return `${input}.${nodeSign(null, Buffer.from(input), keys!.privateKey).toString('base64url')}`;
};
const short = (e: unknown) => String((e as Error)?.message ?? e).replace(/\s+/g, ' ').slice(0, 90);

const work = mkdtempSync(join(tmpdir(), 'pqrollout-jose-'));
async function load(version: string) {
  const dir = join(work, version);
  mkdirSync(dir);
  // npm is a .cmd on Windows, which execFile cannot start without a shell.
  execFileSync(`npm pack jose@${version} --silent`, { cwd: dir, shell: true, stdio: 'ignore' });
  const tgz = readdirSync(dir).find((f) => f.endsWith('.tgz'))!;
  execFileSync('tar', ['xzf', tgz], { cwd: dir });
  const pkg = JSON.parse(readFileSync(join(dir, 'package', 'package.json'), 'utf8'));
  const entry = pkg.exports['.'];
  const file = typeof entry === 'string' ? entry : (entry.import?.default ?? entry.import ?? entry.default);
  return import(pathToFileURL(join(dir, 'package', file)).href);
}

interface Row { version: string; sign: string; verify: string; jwks: string }
const rows: Row[] = [];
for (const version of versions) {
  const row: Row = { version, sign: '', verify: '', jwks: '' };
  if (!keys) {
    row.sign = row.verify = row.jwks = 'runtime cannot create an ML-DSA key';
    rows.push(row);
    continue;
  }
  let jose: any;
  try {
    jose = await load(version);
  } catch (e) {
    row.sign = row.verify = row.jwks = `could not load: ${short(e)}`;
    rows.push(row);
    continue;
  }
  try {
    const token: string = await new jose.SignJWT(claims).setProtectedHeader({ alg: ALG, kid: KID }).sign(keys.privateKey);
    const [h, p, s] = token.split('.');
    row.sign = nodeVerify(null, Buffer.from(`${h}.${p}`), keys.publicKey, Buffer.from(s!, 'base64url')) ? 'yes' : 'no: node:crypto rejects the signature';
  } catch (e) {
    row.sign = `no: ${short(e)}`;
  }
  try {
    await jose.jwtVerify(nodeToken(), keys.publicKey, { algorithms: [ALG] });
    row.verify = 'yes';
  } catch (e) {
    row.verify = `no: ${short(e)}`;
  }
  try {
    const jwk = { ...(keys.publicKey.export({ format: 'jwk' }) as object), kid: KID, alg: ALG, use: 'sig' };
    await jose.jwtVerify(nodeToken(), jose.createLocalJWKSet({ keys: [jwk] }), { algorithms: [ALG] });
    row.jwks = 'yes';
  } catch (e) {
    row.jwks = `no: ${short(e)}`;
  }
  rows.push(row);
}

const major = process.versions.node.split('.')[0];
const md = [
  `# jose releases and ${ALG} (Node ${process.versions.node}, OpenSSL ${process.versions.openssl})`,
  '',
  'sign: jose signs, node:crypto verifies. verify: node:crypto signs, jose verifies with the key.',
  'jwks: node:crypto signs, jose verifies through a JWKS holding the AKP key.',
  '',
  '| jose | sign | verify | jwks |',
  '|---|---|---|---|',
  ...rows.map((r) => `| ${r.version} | ${r.sign} | ${r.verify} | ${r.jwks} |`),
  '',
].join('\n');
mkdirSync(new URL('../../results/', import.meta.url), { recursive: true });
writeFileSync(new URL(`../../results/jose-versions.node${major}.md`, import.meta.url), md);
writeFileSync(new URL(`../../results/jose-versions.node${major}.json`, import.meta.url), JSON.stringify({ node: process.versions.node, rows }, null, 2));
console.log(md);
