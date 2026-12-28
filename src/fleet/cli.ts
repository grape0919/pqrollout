// pqrollout fleet --issuer <dir> --verifier <dir> [--verifier <dir> ...]
//   [--issuer-url <running issuer>]   also read what the deployed issuer publishes;
//                                     may replace --issuer when its code is not at hand
//   [--config pq-fleet.json] [--target ML-DSA-65] [--stage <stage>] [--strict | --allow-unjudged] [--json]
//
// One issuer and the services that verify its tokens, read together. Answers:
// which stage is the whole group at, is anything already broken, and what
// blocks the next step.
//
// pq-fleet.json: { "target": "ML-DSA-65", "issuer": "services/auth",
//                  "issuerUrl": "https://auth.example",
//                  "verifiers": ["services/orders", "services/billing"] }
// Paths are relative to the file. With --stage the exit code is 1 when the
// group has not reached that stage or is in a broken state.
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { classifyAlg } from '../detect/capabilities.ts';
import { STAGES, type GateResult, type Stage } from '../detect/gate.ts';
import type { Site } from '../detect/analyze.ts';
import { probe, type Probe } from '../probe/fetch.ts';
import { loadSchema, validate } from '../schema.ts';

const argv = process.argv.slice(2);
const all = (name: string) => argv.flatMap((a, i) => (a === name && argv[i + 1] ? [argv[i + 1]!] : []));
const one = (name: string) => all(name)[0];
const fail = (msg: string): never => {
  console.error(msg);
  process.exit(2);
};

interface FleetFile {
  target?: string;
  issuer?: string;
  issuerUrl?: string;
  verifiers?: string[];
}
let file: FleetFile = {};
let base = process.cwd();
const configPath = one('--config') ?? (existsSync('pq-fleet.json') ? 'pq-fleet.json' : undefined);
if (configPath) {
  if (!existsSync(configPath)) fail(`No such file: ${configPath}`);
  try {
    file = JSON.parse(readFileSync(configPath, 'utf8')) as FleetFile;
  } catch (e) {
    fail(`Cannot read ${configPath}: ${(e as Error).message}`);
  }
  const problems = validate(file, loadSchema('pq-fleet.schema.json'));
  if (problems.length) fail(problems.map((p) => `${configPath}: ${p}`).join('\n'));
  base = dirname(resolve(configPath));
}
const issuerDir = one('--issuer') ?? (file.issuer ? resolve(base, file.issuer) : undefined);
const verifierDirs = all('--verifier').length ? all('--verifier') : (file.verifiers ?? []).map((v) => resolve(base, v));
const target = one('--target') ?? file.target ?? 'ML-DSA-65';
const wanted = one('--stage') as Stage | undefined;
const strict = argv.includes('--strict');
const allowUnjudged = !strict && argv.includes('--allow-unjudged');
const asJson = argv.includes('--json');
const issuerUrl = one('--issuer-url') ?? file.issuerUrl;
if ((!issuerDir && !issuerUrl) || verifierDirs.length === 0) fail('Give --issuer <dir> and/or --issuer-url <url>, and at least one --verifier <dir>, or a pq-fleet.json.');
if (wanted && !STAGES.includes(wanted)) fail(`--stage must be one of: ${STAGES.join(', ')}`);

// Same extension as this file: .ts when run from source, .js when built.
const detectCli = fileURLToPath(new URL(`../detect/cli${import.meta.url.endsWith('.ts') ? '.ts' : '.js'}`, import.meta.url));
interface Report {
  gate: GateResult;
  sites: Site[];
  summary: { filesScanned: number };
}
function read(dir: string): Report {
  // reject-old applies every rule, so one run yields all the facts needed.
  const r = spawnSync(process.execPath, [detectCli, dir, '--json', '--stage', 'reject-old', '--target', target, ...(allowUnjudged ? ['--allow-unjudged'] : [])], {
    encoding: 'utf8',
    maxBuffer: 1 << 28,
  });
  if (r.status === 2 || !r.stdout) fail(`Could not read ${dir}: ${r.stderr.trim()}`);
  return JSON.parse(r.stdout) as Report;
}

const CANNOT_ACCEPT = new Set(['verifier-cannot-accept-ml-dsa', 'runtime-lacks-ml-dsa', 'verifier-does-not-accept-target']);
const STILL_OLD = new Set(['verifier-still-accepts-classical', 'verifier-without-allowlist']);

interface Member {
  name: string;
  role: 'issuer' | 'verifier';
  dir: string;
  applicable: boolean;
  /** Every public-key verifier in it can and does accept the target. */
  acceptsNew: boolean;
  /** No verifier in it still accepts a classical public-key algorithm. */
  rejectsOld: boolean;
  /** It has a verifier that accepts the target and no classical algorithm. */
  requiresNew: boolean;
  signsNew: boolean;
  signsOld: boolean;
  reasons: { rule: string; where: string }[];
  unverified: number;
  /** Of those, sites of its own whose algorithms could not be read: they keep it from counting as ready. */
  unjudgedFailing: number;
  /**
   * Set for a service named as a verifier in which no verifier of the issuer's tokens was found:
   * nothing is known about it, which is not the same as being ready.
   */
  verifierNotFound?: string;
}

/** Why no verifier was found, as far as it can be told. */
function whyNotFound(gate: GateResult, sites: Site[], filesScanned: number): string {
  const failing = gate.unverified.find((u) => u.fails);
  if (failing?.where === '(project)' || (filesScanned === 0 && !gate.unverified.length)) return 'it has no JavaScript or TypeScript file, and nothing else is read';
  if (failing) return `its code could not be read (${failing.where}: ${failing.reason})`;
  if (gate.unverified.length) return `what it uses is not read (${gate.unverified[0]!.where}: ${gate.unverified[0]!.reason})`;
  const others = gate.external.filter((x) => x.role !== 'sign');
  if (others.length) return `the verifiers read in it take tokens of another party (${[...new Set(others.map((x) => x.issuer))].join(', ')})`;
  if (sites.some((s) => s.role !== 'sign' && s.role !== 'issue')) return 'only shared-secret (HMAC) verification was read in it';
  return 'no code that verifies a JWT was read in it';
}

function member(dir: string, role: Member['role']): Member {
  const { gate, sites, summary } = read(dir);
  const own = (s: Site) => !gate.external.some((x) => x.where === `${s.file}:${s.line}`);
  const literal = (s: Site) => (s.algorithms.kind === 'literal' ? s.algorithms.values : undefined);
  const signers = sites.filter((s) => s.role === 'sign' && own(s) && literal(s)?.some((a) => classifyAlg(a) !== 'hmac'));
  const verifiers = sites.filter((s) => s.role !== 'sign' && s.role !== 'issue' && own(s) && literal(s));
  const reasons = gate.violations.filter((v) => CANNOT_ACCEPT.has(v.rule) || STILL_OLD.has(v.rule)).map((v) => ({ rule: v.rule, where: v.where }));
  return {
    name: basename(resolve(dir)),
    role,
    dir,
    applicable: gate.applicable,
    acceptsNew: !gate.violations.some((v) => CANNOT_ACCEPT.has(v.rule)),
    rejectsOld: !gate.violations.some((v) => STILL_OLD.has(v.rule)),
    requiresNew: verifiers.some((s) => literal(s)!.includes(target) && !literal(s)!.some((a) => classifyAlg(a) === 'classical')),
    signsNew: signers.some((s) => literal(s)!.includes(target)),
    signsOld: signers.some((s) => literal(s)!.some((a) => classifyAlg(a) === 'classical')),
    reasons,
    unverified: gate.unverified.length,
    unjudgedFailing: gate.unverified.filter((u) => u.fails).length,
    ...(role === 'verifier' && gate.publicKeyVerifiers === 0 ? { verifierNotFound: whyNotFound(gate, sites, summary.filesScanned) } : {}),
  };
}

let live: Probe | undefined;
if (issuerUrl) {
  try {
    live = await probe(issuerUrl, target);
  } catch (e) {
    fail(`Could not read the running issuer: ${(e as Error).message}`);
  }
}
// Without the issuer's code, the running issuer is all that is known about it.
const issuer: Member = issuerDir
  ? member(issuerDir, 'issuer')
  : { name: new URL(issuerUrl!).host, role: 'issuer', dir: issuerUrl!, applicable: false, acceptsNew: true, rejectsOld: true, requiresNew: false, signsNew: false, signsOld: false, reasons: [], unverified: 0, unjudgedFailing: 0 };

// ---- code against what is deployed ----
// The published keys settle the question only at the two ends: with no target
// key nothing verifiable is signed with it, and with only the target key
// nothing verifiable is signed classically.
const drift: string[] = [];
if (live) {
  if (issuer.signsNew && !live.publishesTarget) {
    drift.push(`The issuer's code signs with ${target}, but the running issuer publishes no ${target} key. Deployed as is, its tokens could not be verified by anyone. Publish the key first.`);
  }
  if (issuer.signsOld && live.state === 'target only') {
    drift.push(`The issuer's code signs with a classical algorithm, but the running issuer publishes only ${target} keys.`);
  }
  if (!issuer.signsNew && !issuer.signsOld) {
    if (live.state === 'classical only') issuer.signsOld = true;
    if (live.state === 'target only') issuer.signsNew = true;
  }
  for (const f of live.findings.filter((x) => x.level === 'problem')) drift.push(`Running issuer: ${f.message}`);
}
const verifiers = verifierDirs.map((d) => member(d, 'verifier'));
const members = [issuer, ...verifiers];
const consumers = members.filter((m) => (m.applicable || m.role === 'verifier') && (m.role === 'verifier' || issuerDir));

// ---- broken states: tokens in flight that some consumer cannot verify ----
const broken: string[] = [];
if (issuer.signsNew) {
  for (const m of consumers.filter((c) => !c.acceptsNew)) {
    broken.push(`${issuer.name} signs with ${target}, but ${m.name} cannot accept it (${m.reasons.filter((r) => CANNOT_ACCEPT.has(r.rule)).length} reasons).`);
  }
}
if (issuer.signsOld) {
  for (const m of consumers.filter((c) => c.requiresNew)) {
    broken.push(`${issuer.name} still signs with a classical algorithm, but ${m.name} has a verifier that accepts only ${target}.`);
  }
}

// ---- stage reached by the group as a whole ----
// What was not judged: with --strict all of it counts, by default the member's own unreadable sites.
const unjudged = (m: Member) => (strict ? m.unverified : m.unjudgedFailing) > 0 || (m.verifierNotFound !== undefined && !allowUnjudged);
const notReady = (m: Member) => !m.acceptsNew || unjudged(m);
const allAccept = consumers.every((m) => !notReady(m));
// What is deployed bounds the stage: code that signs with the target does not count until the key is out.
const emits = issuer.signsNew && !issuer.signsOld && (!live || live.publishesTarget);
const allReject = consumers.every((m) => m.rejectsOld && !unjudged(m));
let reached: Stage | 'not started' = 'not started';
if (allAccept) reached = 'accept-new';
if (allAccept && emits) reached = 'emit-new';
if (allAccept && emits && allReject) reached = 'reject-old';

let next: string;
if (broken.length) next = 'Fix the broken state first.';
else if (drift.length) next = 'Resolve the difference between code and the running issuer first.';
else if (reached === 'not started') next = `Blocked before accept-new by: ${consumers.filter(notReady).map((m) => m.name).join(', ')}. The issuer must keep signing with the classical algorithm.`;
else if (reached === 'accept-new') {
  const wait = live?.jwksMaxAge !== undefined ? `${live.jwksMaxAge} s (the JWKS cache lifetime)` : 'as long as verifiers cache the JWKS';
  const unknown = verifiers.filter((m) => m.verifierNotFound !== undefined).map((m) => m.name);
  next = unknown.length
    ? `Every verifier that was read accepts ${target}; nothing is known about ${unknown.join(', ')}. Check ${unknown.length > 1 ? 'them' : 'it'} by hand first. `
    : `Every verifier accepts ${target}. `;
  if (!live) next += `The issuer (${issuer.name}) can switch its signing algorithm once its ${target} key has been published for ${wait}.`;
  else if (!live.publishesTarget) next += `The running issuer does not publish a ${target} key yet: publish it, wait ${wait}, then switch the signing algorithm.`;
  else next += `The running issuer already publishes a ${target} key; once it has been out for ${wait}, the signing algorithm can be switched.`;
}
else if (reached === 'emit-new') next = `Classical algorithms can be removed from: ${consumers.filter((m) => !m.rejectsOld).map((m) => m.name).join(', ')}. Wait until every classical token has expired first.`;
else next = 'Migration complete in the code that was read.';

const rank = (s: Stage | 'not started') => (s === 'not started' ? -1 : STAGES.indexOf(s));
const passed = broken.length === 0 && drift.length === 0 && (!wanted || rank(reached) >= rank(wanted));

if (asJson) {
  console.log(JSON.stringify({ schemaVersion: 1, target, reached, broken, drift, next, passed, live, members }, null, 2));
} else {
  const yn = (b: boolean) => (b ? 'yes' : 'no');
  console.log(`pqrollout fleet  target ${target}`);
  console.log('');
  console.log('service'.padEnd(28) + 'role'.padEnd(10) + 'accepts new'.padEnd(13) + 'signs'.padEnd(12) + 'rejects old'.padEnd(13) + 'not judged');
  for (const m of members) {
    // Only the issuer's signing matters to the group; a verifier's own signers are another group's business.
    const signs = m.role !== 'issuer' ? '-' : m.signsNew && m.signsOld ? 'both' : m.signsNew ? 'new' : m.signsOld ? 'classical' : 'not read';
    if (m.role === 'issuer' && !issuerDir) {
      console.log(m.name.slice(0, 27).padEnd(28) + m.role.padEnd(10) + '(no code)'.padEnd(13) + signs.padEnd(12) + '(no code)'.padEnd(13) + '-');
      continue;
    }
    const na = !m.applicable && m.reasons.length === 0;
    const cell = (b: boolean) => (m.verifierNotFound !== undefined && b ? 'not found' : na ? 'n/a' : yn(b));
    console.log(
      m.name.slice(0, 27).padEnd(28) + m.role.padEnd(10) + cell(m.acceptsNew).padEnd(13) + signs.padEnd(12) + cell(m.rejectsOld).padEnd(13) + m.unverified,
    );
  }
  console.log('');
  console.log(`GROUP STAGE: ${reached}`);
  if (live) console.log(`RUNNING ISSUER ${live.url}: ${live.state}; keys ${live.signingKeys.map((k) => k.alg ?? k.kty).join(', ')}`);
  for (const b of broken) console.log(`BROKEN: ${b}`);
  for (const d of drift) console.log(`MISMATCH: ${d}`);
  console.log(`NEXT: ${next}`);
  for (const m of consumers.filter((c) => !c.acceptsNew)) {
    console.log('');
    console.log(`${m.name} cannot accept ${target}:`);
    for (const r of m.reasons.filter((x) => CANNOT_ACCEPT.has(x.rule))) console.log(`  [${r.rule}] ${r.where}`);
  }
  const notFound = verifiers.filter((m) => m.verifierNotFound !== undefined);
  if (notFound.length) {
    console.log('');
    console.log(`No verifier of public-key tokens found (${notFound.length})${allowUnjudged ? ', let through by --allow-unjudged' : ''}:`);
    for (const m of notFound) console.log(`  ${m.name}: ${m.verifierNotFound}`);
    if (!allowUnjudged) console.log("  Check these by hand. Take a service out of the group if it does not verify this issuer's tokens, or pass --allow-unjudged.");
  }
  if (wanted) console.log(`\nREQUIRED STAGE ${wanted}: ${passed ? 'PASS' : 'FAIL'}`);
}
if (!passed) process.exitCode = 1;
