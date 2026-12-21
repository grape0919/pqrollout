// pqrollout probe <issuer URL | JWKS URL> [--jwks] [--target ML-DSA-65] [--expect <state>] [--json]
//
// Reads what a running issuer publishes. Sends two unauthenticated GET requests
// (discovery, then the JWKS it points to) and nothing else.
//   --jwks     the URL is the JWKS itself; skip discovery
//   --expect   classical | published | advertised | target-only ; exit 1 if the issuer is not there
import { probe } from './fetch.ts';

const argv = process.argv.slice(2);
const flag = (n: string) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : undefined);
const VALUE = ['--target', '--expect'];
const url = argv.find((a, i) => !a.startsWith('--') && !VALUE.includes(argv[i - 1] ?? ''));
const target = flag('--target') ?? 'ML-DSA-65';
const expect = flag('--expect');
const EXPECT = { classical: 'classical only', published: 'target key published', advertised: 'target key published and advertised', 'target-only': 'target only' } as const;
const usage = (m: string): never => {
  console.error(m);
  process.exit(2);
};
if (!url || !/^https?:\/\//.test(url)) usage('Give the issuer URL, e.g. https://issuer.example, or a JWKS URL with --jwks.');
if (expect && !(expect in EXPECT)) usage(`--expect must be one of: ${Object.keys(EXPECT).join(', ')}`);

try {
  const result = await probe(url!, target, argv.includes('--jwks'));
  const { advertised, discovery, jwksUrl } = result;
  const jwks = { bytes: result.jwksBytes, maxAge: result.jwksMaxAge };
  const met = !expect || result.state === EXPECT[expect as keyof typeof EXPECT];

  if (argv.includes('--json')) {
    console.log(JSON.stringify({ schemaVersion: 1, ...result, expectationMet: expect ? met : undefined }, null, 2));
  } else {
    console.log(`pqrollout probe  ${url}`);
    console.log(`discovery: ${discovery ?? '(skipped)'}`);
    console.log(`jwks:      ${jwksUrl}  (${jwks.bytes} bytes${jwks.maxAge !== undefined ? `, cacheable ${jwks.maxAge} s` : ''})`);
    console.log(`advertised ID token algorithms: ${advertised ? advertised.join(', ') : '(not stated)'}`);
    console.log('signing keys:');
    for (const k of result.signingKeys) console.log(`  ${(k.kty ?? '?').padEnd(4)} ${(k.alg ?? '(no alg)').padEnd(10)} ${k.kid ?? '(no kid)'}`);
    console.log('');
    console.log(`STATE: ${result.state}  (target ${target})`);
    for (const f of result.findings) console.log(`  ${f.level.toUpperCase()} [${f.rule}] ${f.message}`);
    if (expect) console.log(`\nEXPECTED ${EXPECT[expect as keyof typeof EXPECT]}: ${met ? 'PASS' : 'FAIL'}`);
  }
  if (!met || (expect && result.findings.some((f) => f.level === 'problem'))) process.exitCode = 1;
} catch (e) {
  console.error(`probe failed: ${(e as Error).message}`);
  process.exit(2);
}
