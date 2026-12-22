// Which oauth4webapi releases accept an ML-DSA-65 token? openid-client 6 verifies
// signatures through oauth4webapi (jose is only used there to decrypt), and its ranges
// allow anything from oauth4webapi 3.1 up, so what a project gets depends on its lockfile.
//
//   node src/harness/oauth4webapi-versions.ts [version ...]
//
// Each release is fetched with "npm pack" into a temporary directory; it has no
// dependencies. One local server publishes a JWKS with an RSA and an ML-DSA-65 key.
// Per release:
//   accept-new  an RS256 token against that JWKS
//   emit-new    an ML-DSA-65 token, ML-DSA-65 allowed
// both through validateJwtAccessToken, the resource-server check, which verifies the signature.
//   id-token    an ML-DSA-65 ID token in a token endpoint response, through
//               processAuthorizationCodeResponse, the path openid-client 6 and Auth.js take.
//               That path checks the algorithm and the claims but not the signature (TLS is
//               trusted, as OpenID Connect allows), so on a runtime without ML-DSA the
//               signature is random bytes of the right length.
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID, sign as nodeSign, type KeyObject } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const DEFAULT_VERSIONS = ['3.1.1', '3.3.0', '3.5.1', '3.6.0', '3.7.0', '3.8.0', '3.8.1', '3.8.5', '3.8.9'];
const versions = process.argv.slice(2).length ? process.argv.slice(2) : DEFAULT_VERSIONS;

const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
let pq: { privateKey: KeyObject; publicKey: KeyObject } | undefined;
try {
  pq = generateKeyPairSync('ml-dsa-65');
} catch {
  // this runtime has no ML-DSA
}
const jwk = (k: KeyObject, kid: string, alg: string) => ({ ...(k.export({ format: 'jwk' }) as object), kid, alg, use: 'sig' });
// On a runtime without ML-DSA the JWKS still carries an ML-DSA-65 entry of the right shape
// (a 1,952-byte public key), so accept-new asks the same question everywhere.
const akp = (k: KeyObject | undefined) => (k ? jwk(k, 'mldsa65', 'ML-DSA-65') : { kty: 'AKP', alg: 'ML-DSA-65', kid: 'mldsa65', use: 'sig', pub: randomBytes(1952).toString('base64url') });
const JWKS = { keys: [jwk(rsa.publicKey, 'rsa', 'RS256'), akp(pq?.publicKey)] };
const server = createServer((_q, s) => {
  s.writeHead(200, { 'content-type': 'application/json' });
  s.end(JSON.stringify(JWKS));
});
await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
const ISSUER = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
const AUDIENCE = 'api://harness';
const b64 = (x: object) => Buffer.from(JSON.stringify(x)).toString('base64url');
const token = (alg: 'RS256' | 'ML-DSA-65') => {
  const now = Math.floor(Date.now() / 1000);
  const input = `${b64({ alg, kid: alg === 'RS256' ? 'rsa' : 'mldsa65', typ: 'at+jwt' })}.${b64({ iss: ISSUER, sub: 'user-1', aud: AUDIENCE, client_id: 'c', iat: now - 5, exp: now + 600, jti: randomUUID() })}`;
  return `${input}.${nodeSign(alg === 'RS256' ? 'sha256' : null, Buffer.from(input), alg === 'RS256' ? rsa.privateKey : pq!.privateKey).toString('base64url')}`;
};
const idToken = () => {
  const now = Math.floor(Date.now() / 1000);
  const input = `${b64({ alg: 'ML-DSA-65', kid: 'mldsa65' })}.${b64({ iss: ISSUER, sub: 'user-1', aud: 'c', iat: now - 5, exp: now + 600 })}`;
  return `${input}.${(pq ? nodeSign(null, Buffer.from(input), pq.privateKey) : randomBytes(3309)).toString('base64url')}`;
};
const short = (e: unknown) => String((e as Error)?.message ?? e).replace(/\s+/g, ' ').slice(0, 90);

const work = mkdtempSync(join(tmpdir(), 'pqrollout-o4w-'));
async function load(version: string) {
  const dir = join(work, version);
  mkdirSync(dir);
  // npm is a .cmd on Windows, which execFile cannot start without a shell.
  execFileSync(`npm pack oauth4webapi@${version} --silent`, { cwd: dir, shell: true, stdio: 'ignore' });
  const tgz = readdirSync(dir).find((f) => f.endsWith('.tgz'))!;
  execFileSync('tar', ['xzf', tgz], { cwd: dir });
  const pkg = JSON.parse(readFileSync(join(dir, 'package', 'package.json'), 'utf8'));
  const entry = pkg.exports?.['.'];
  const file = typeof entry === 'string' ? entry : (entry?.import?.default ?? entry?.import ?? entry?.default ?? pkg.main);
  return import(pathToFileURL(join(dir, 'package', file)).href);
}

interface Row { version: string; acceptNew: string; emitNew: string; idToken: string }
const rows: Row[] = [];
for (const version of versions) {
  const row: Row = { version, acceptNew: '', emitNew: '', idToken: '' };
  let oauth: any;
  try {
    oauth = await load(version);
  } catch (e) {
    row.acceptNew = row.emitNew = row.idToken = `could not load: ${short(e)}`;
    rows.push(row);
    continue;
  }
  const check = async (alg: 'RS256' | 'ML-DSA-65') => {
    try {
      const request = new Request('http://rs.test/r', { headers: { authorization: `Bearer ${token(alg)}` } });
      const options: Record<string | symbol, unknown> = { signingAlgorithms: [alg] };
      if (oauth.allowInsecureRequests) options[oauth.allowInsecureRequests] = true;
      await oauth.validateJwtAccessToken({ issuer: ISSUER, jwks_uri: `${ISSUER}/jwks.json` }, request, AUDIENCE, options);
      return 'accept';
    } catch (e) {
      return `rejects: ${short(e)}`;
    }
  };
  row.acceptNew = await check('RS256');
  row.emitNew = pq ? await check('ML-DSA-65') : 'runtime cannot create an ML-DSA key';
  try {
    // The provider's discovery document lists the algorithm, as one that issues it would.
    const as = { issuer: ISSUER, id_token_signing_alg_values_supported: ['RS256', 'ML-DSA-65'] };
    const response = new Response(JSON.stringify({ access_token: 'at', token_type: 'bearer', id_token: idToken() }), { headers: { 'content-type': 'application/json' } });
    await oauth.processAuthorizationCodeResponse(as, { client_id: 'c' }, response, { requireIdToken: true });
    row.idToken = 'accept';
  } catch (e) {
    row.idToken = `rejects: ${short(e)}`;
  }
  rows.push(row);
}
server.close();

const node = process.versions.node;
const out = fileURLToPath(new URL(`../../results/oauth4webapi-versions.node${node.split('.')[0]}`, import.meta.url));
writeFileSync(`${out}.json`, JSON.stringify({ node, openssl: process.versions.openssl, rows }, null, 2) + '\n');
const md = [
  `# oauth4webapi releases and ML-DSA-65 (Node ${node}, OpenSSL ${process.versions.openssl})`,
  '',
  'Generated by `npm run oauth4webapi-versions`. accept-new and emit-new: validateJwtAccessToken against a JWKS with an RSA and an ML-DSA-65 key; it verifies the signature.',
  '',
  'id-token: an ML-DSA-65 ID token in a token endpoint response, through processAuthorizationCodeResponse, with the algorithm listed in the provider metadata. This path does not check the signature: the ID token comes straight from the token endpoint over TLS, which OpenID Connect Core 1.0, section 3.1.3.7, allows in place of a signature check. So it says only whether the algorithm is let through.',
  '',
  '| version | accept-new (RS256 token) | emit-new (ML-DSA-65 token) | id-token (signature not checked) |',
  '|---|---|---|---|',
  ...rows.map((r) => `| ${r.version} | ${r.acceptNew} | ${r.emitNew} | ${r.idToken} |`),
  '',
];
writeFileSync(`${out}.md`, md.join('\n'));
console.log(md.join('\n'));
