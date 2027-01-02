// pqrollout check <directory> [--json] [--include-tests]
//   [--stage accept-new|emit-new|reject-old] [--target ML-DSA-65] [--strict] [--allow-unjudged]
//   [--baseline <file>] [--write-baseline <file>] [--package <dir> ...]
// With --stage the exit code is 1 when the stage conditions are not met.
// Reports how ready a Node.js project's JWT handling is for a move to ML-DSA.
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { append, analyzeFile, FASTIFY_CALL, forwardersIn, type Algorithms, type CookieUse, type Site, type UnreadUse } from './analyze.ts';
import { CAPABILITIES, classifyAlg, compareVersions, libraryOf } from './capabilities.ts';
import { importedPackages, JWT_PRIMITIVES, jwtUnderneath, lockGraphFor, type Underneath } from './deps.ts';
import { evaluate, notReadableAdvice, STAGES, UNKNOWN_KEY, toBaseline, type Baseline, type GateResult, type Stage } from './gate.ts';
import { externalIssuerOf, type IssuerConfig } from './issuers.ts';
import { aliasesIn, ProjectModules } from './modules.ts';
import { loadSchema, validate } from '../schema.ts';
import { declaredLibraries, isTestFile, jwtLibrariesIn, MAX_SOURCE_BYTES, nodeRuntime, packageOfLibrary, pinApplies, resolveVersion, runtimeHasMlDsa, scriptOf, walk, workspaceAbove, type LibraryVersion, type OtherLanguage } from './project.ts';

type Level = 'blocker' | 'warning' | 'info';
interface Finding {
  level: Level;
  rule: string;
  where: string;
  message: string;
  /** For a library or runtime finding: the packages it applies to ('.' for the root). */
  packages?: string[];
}

const argv = process.argv.slice(2);
const VALUE_FLAGS = ['--stage', '--target', '--baseline', '--write-baseline', '--config', '--package'];
const flag = (name: string) => (argv.includes(name) ? argv[argv.indexOf(name) + 1] : undefined);
const flagAll = (name: string) => argv.flatMap((a, i) => (a === name && argv[i + 1] !== undefined ? [argv[i + 1]!] : []));
const positional = argv.filter((a, i) => !a.startsWith('--') && !VALUE_FLAGS.includes(argv[i - 1] ?? ''));
const root = resolve(positional[0] ?? '.');
// Optional project file. Command-line flags win over it.
interface ProjectConfig extends IssuerConfig {
  stage?: Stage;
  target?: string;
  strict?: boolean;
  allowUnjudged?: boolean;
  baseline?: string;
  /** Algorithms of sites the code does not state, with the reason they are known. */
  sites?: SiteDeclaration[];
}
interface SiteDeclaration {
  /** Path relative to the project directory, as the report prints it. */
  file: string;
  line?: number;
  api?: string;
  algorithms: string[];
  reason: string;
}
let config: ProjectConfig = {};
const configPath = flag('--config') ?? resolve(root, 'pq-migration.json');
if (existsSync(configPath)) {
  try {
    config = JSON.parse(readFileSync(configPath, 'utf8')) as ProjectConfig;
  } catch (e) {
    console.error(`Cannot read ${configPath}: ${(e as Error).message}`);
    process.exit(2);
  }
  // A misspelt key would otherwise be ignored without a word, and a gate run without the
  // setting the file meant to give it.
  const problems = validate(config, loadSchema('pq-migration.schema.json'));
  if (problems.length) {
    for (const p of problems) console.error(`${configPath}: ${p}`);
    process.exit(2);
  }
} else if (flag('--config')) {
  console.error(`No such file: ${configPath}`);
  process.exit(2);
}
const stage = (flag('--stage') ?? config.stage) as Stage | undefined;
const target = flag('--target') ?? config.target ?? 'ML-DSA-65';
const strict = argv.includes('--strict') || config.strict === true;
// By default the project's own unreadable sites fail the gate; this lets them through. --strict wins.
const allowUnjudged = !strict && (argv.includes('--allow-unjudged') || config.allowUnjudged === true);
if (stage && !STAGES.includes(stage)) {
  console.error(`--stage must be one of: ${STAGES.join(', ')}`);
  process.exit(2);
}
if (!/^ML-DSA-(44|65|87)$/.test(target)) {
  console.error('--target must be ML-DSA-44, ML-DSA-65 or ML-DSA-87');
  process.exit(2);
}
const asJson = argv.includes('--json');
const includeTests = argv.includes('--include-tests');

if (!existsSync(root) || !statSync(root).isDirectory()) {
  console.error(`Not a directory: ${root}`);
  process.exit(2);
}
const walked = walk(root);
const rel = (f: string) => relative(root, f).replaceAll('\\', '/');

// Exported string / string-array constants across the project, by name. Only
// names defined exactly once are kept, so a lookup cannot pick the wrong one.
const ALG_TOKEN = /(?:HS|RS|PS|ES)(?:256|384|512)|ES256K|EdDSA|Ed25519|Ed448|ML-DSA-\d\d/;
const ALG_ONLY = new RegExp(`^(?:${ALG_TOKEN.source}|none)$`);
/** Names declared once in a file and set to a string there: name -> the literal with its quotes. */
function stringConstants(text: string): Map<string, string | undefined> {
  const out = new Map<string, string | undefined>();
  for (const m of text.matchAll(/^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+(\w+)\b[^=\n]{0,200}=[ \t]*(['"][^'"\n]+['"])?/gm)) {
    out.set(m[1]!, out.has(m[1]!) ? undefined : m[2]);
  }
  return out;
}
// name -> every definition found; each definition is a list of literals and/or
// references to other constants (resolved below).
const defs = new Map<string, string[][]>();
const texts = new Map<string, string>();
/** What is read for calls: the sources, and the scripts in Svelte, Vue and Astro components. */
const readable = [...walked.sources, ...walked.components.filter((f) => !f.endsWith('.mdx'))];
// A large repository takes half a minute to read. Say so to a person at a terminal; output and CI logs stay as they are.
if (process.stderr.isTTY && readable.length > 2000) process.stderr.write(`Reading ${readable.length} files...\n`);
for (const [i, file] of readable.entries()) {
  const whole = readFileSync(file, 'utf8');
  const text = i < walked.sources.length ? whole : scriptOf(file, whole);
  texts.set(file, text);
  if (!/export\s+(?:const|enum)/.test(text)) continue;
  let own: Map<string, string | undefined> | undefined;
  for (const m of text.matchAll(/export\s+const\s+(\w+)\s*(?::[^=\n]{1,1000})?=\s*(\[[^\]]{0,2000}\]|['"][^'"\n]+['"]|[A-Za-z_]\w*(?:\.\w+)?(?=\s*(?:[;\n]|$)))/g)) {
    let body = m[2]!;
    // `const ALGORITHM = 'ES256'; export const SIGNING_ALGORITHM = ALGORITHM` (open-pencil)
    if (/^\w+$/.test(body)) {
      own ??= stringConstants(text);
      const literal = own.get(body);
      if (!literal) continue;
      body = literal;
    }
    const parts = body.startsWith('[')
      ? body.slice(1, -1).split(',').map((x) => x.trim()).filter(Boolean)
      : [body];
    const entries = parts.map((x) => (/^['"]/.test(x) ? x.slice(1, -1) : `@${x.replace(/^\.\.\./, '')}`));
    if (entries.length && entries.every((e) => (e.startsWith('@') ? /^@\w+(?:\.\w+)?$/.test(e) : ALG_ONLY.test(e)))) {
      append(defs, m[1]!, entries);
    }
  }
  // Members of a constant object or a string enum: `OAuthSigningAlgorithm.ES256` (medplum keeps
  // its algorithm names in `export const OAuthSigningAlgorithm = { ES256: 'ES256', ... } as const`).
  for (const m of text.matchAll(/export\s+(?:const\s+(\w+)\s*(?::[^=\n]{1,1000})?=\s*\{|(?:const\s+)?enum\s+(\w+)\s*\{)([^{}]*)\}/g)) {
    const name = m[1] ?? m[2]!;
    for (const e of m[3]!.matchAll(/(?:^|[,\s])['"]?(\w+)['"]?\s*[:=]\s*['"]([^'"\n]+)['"]/g)) {
      if (ALG_ONLY.test(e[2]!)) append(defs, `${name}.${e[1]}`, [e[2]!]);
    }
  }
}
// Only names defined exactly once are used, so a lookup cannot pick the wrong one.
const globals = new Map<string, string[]>();
for (let pass = 0; pass < 4; pass++) {
  for (const [name, list] of defs) {
    if (globals.has(name) || list.length !== 1) continue;
    const out: string[] = [];
    let ok = true;
    for (const e of list[0]!) {
      if (!e.startsWith('@')) out.push(e);
      else if (globals.has(e.slice(1))) out.push(...globals.get(e.slice(1))!);
      else ok = false;
    }
    if (ok) globals.set(name, out);
  }
}

// The package a file belongs to: the nearest directory above it with a package.json.
const packageDirs = walked.packageJsons
  .map((p) => rel(p).replace(/\/?package\.json$/, ''))
  .sort((a, b) => b.length - a.length);
const packageOf = (file: string) => packageDirs.find((d) => d === '' || file.startsWith(`${d}/`)) ?? '';

// Test support outside the test directories: a file in a directory named like test support
// (`integration/`, `support/`, `harness/`, `stubs/`, `fakes/`) that only tests import, such as
// a stand-in identity provider for an integration test, is test code too. The name alone is not
// enough (`integration/github.ts` can be production code), and neither are the imports alone:
// they are matched by path, relative ones exactly and aliased ones (`@/x/y`, `~/x/y`, `#x/y`,
// `src/x/y`) by the end of the path, so an import through a base URL or a workspace name is not
// seen, and a production file can look as if only tests import it. A file nothing imports may be
// an entry point and is kept, and so is one whose name or package.json says it is one.
const testSupport = new Set<string>();
if (!includeTests) {
  const stem = (p: string) => p.replace(/\.[cm]?[jt]sx?$/, '').replace(/\/index$/, '');
  const byPath = new Map<string, string[]>(); // stem -> importing files
  const aliased = new Map<string, { importer: string; rest: string }[]>(); // last segment -> imports
  const SPEC = /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|^[ \t]*import\s+)['"]([^'"\n]+)['"]/gm;
  // Svelte, Vue, Astro and MDX components import modules too, and they are production code.
  for (const file of [...walked.sources, ...walked.components]) {
    const importer = rel(file);
    const text = texts.get(file) ?? readFileSync(file, 'utf8');
    for (const m of text.matchAll(SPEC)) {
      const spec = m[1]!;
      if (spec.startsWith('.')) {
        const parts: string[] = [];
        for (const seg of `${importer.replace(/[^/]*$/, '')}${spec}`.split('/')) {
          if (seg === '..') parts.pop();
          else if (seg !== '.' && seg !== '') parts.push(seg);
        }
        const key = stem(parts.join('/'));
        append(byPath, key, importer);
      } else {
        const alias = /^(?:[@~]\/|#\/?|src\/)(.+)$/.exec(spec);
        if (alias) {
          const rest = stem(alias[1]!);
          const last = rest.replace(/^.*\//, '');
          append(aliased, last, { importer, rest });
        }
      }
    }
  }
  const ENTRY = /(^|\/)(index|main|server|app|cli|worker|instrumentation|middleware)\.[cm]?[jt]sx?$/;
  const SUPPORT_DIR = /(^|\/)(integration|support|harness|stubs?|fakes?)\//;
  for (const file of walked.sources) {
    const f = rel(file);
    if (isTestFile(f) || ENTRY.test(f) || !SUPPORT_DIR.test(f)) continue;
    const key = stem(f);
    const pkg = packageOf(f);
    const importers = [
      ...(byPath.get(key) ?? []),
      ...(aliased.get(key.replace(/^.*\//, '')) ?? []).filter((a) => (key === a.rest || key.endsWith(`/${a.rest}`)) && packageOf(a.importer) === pkg).map((a) => a.importer),
    ];
    if (!importers.length || !importers.every(isTestFile)) continue;
    const manifest = join(root, pkg, 'package.json');
    const own = pkg ? key.slice(pkg.length + 1) : key;
    if (existsSync(manifest) && readFileSync(manifest, 'utf8').includes(own)) continue;
    testSupport.add(f);
  }
}
// A generated bundle kept in the repository (`tenant-admin.cjs` in FluidFramework) is a copy of other
// people's code on a few very long lines. What it can do says nothing about what the product does with it.
const bundled = new Set<string>();
for (const file of walked.sources) {
  const text = texts.get(file)!;
  if (/\.min\.[cm]?js$/.test(file) || (text.length > 50_000 && text.length / (text.match(/\n/g)?.length || 1) > 500)) bundled.add(rel(file));
}
// All there is: a deployed copy without its sources is read as it is.
if (bundled.size === walked.sources.length) bundled.clear();
const skipped = (f: string) => bundled.has(f) || (!includeTests && (isTestFile(f) || testSupport.has(f)));

// Example projects next to the product (`examples/custom-session-jwt` in keystone) do not say what the
// product does. They are read, named and left out of the verdict and the gate, unless they are all
// there is or were asked for with --package.
const EXAMPLE = /(^|\/)examples?\//;
const askedFor = flagAll('--package').map((d) => `${d.replaceAll('\\', '/').replace(/^\.\//, '').replace(/\/+$/, '')}/`);
const besideProduct = !includeTests && readable.some((f) => !skipped(rel(f)) && !EXAMPLE.test(rel(f)));
const isExample = (f: string) => besideProduct && EXAMPLE.test(f) && !askedFor.some((d) => EXAMPLE.test(d) && f.startsWith(d));
const exampleFiles: string[] = [];

// The parser and the walk over the tree recurse. Code nested thousands of levels deep ends in a stack
// overflow; that is input the tool cannot read (exit 2), not a stage that is not met (exit 1).
function reading<T>(file: string, read: () => T): T {
  try {
    return read();
  } catch (e) {
    if (!(e instanceof RangeError)) throw e;
    console.error(`Cannot read ${rel(file)}: its code is nested too deeply.`);
    process.exit(2);
  }
}

// Modules of the project that pass a library on, and names in package.json that stand for one.
const manifests = [...walked.packageJsons, ...walked.packageJsons.flatMap((p) => ['deno.json', 'deno.jsonc'].map((n) => join(dirname(p), n))), join(root, 'deno.json')]
  .filter((p, i, all) => all.indexOf(p) === i && existsSync(p))
  .map((p) => {
    try {
      return { dir: rel(dirname(p)), json: JSON.parse(readFileSync(p, 'utf8')) };
    } catch {
      return { dir: rel(dirname(p)), json: undefined };
    }
  });
const aliases = new Map(manifests.flatMap((m) => aliasesIn(m.json)).filter(([, name]) => libraryOf(name)));
const modules = new ProjectModules(
  new Map(readable.filter((f) => !skipped(rel(f))).map((f) => [rel(f), texts.get(f)!])),
  aliases,
  new Map(manifests.flatMap((m) => (typeof m.json?.name === 'string' ? [[m.json.name, m.dir] as [string, string]] : []))),
);
const dependencies = new Set(manifests.flatMap((m) => ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'].flatMap((f) => Object.keys(m.json?.[f] ?? {}))));
const linked = modules.segments();
const aliased = aliases.size ? new RegExp(`['"\`](?:${[...aliases.keys()].map((a) => a.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')).join('|')})['"\`/]`) : undefined;

// Project functions that hand out the library's own sign / verify (see forwardersIn).
const forwarders = new Map<string, string>();
const forwarderFiles = new Set<string>();
for (const file of walked.sources) {
  if (skipped(rel(file))) continue;
  for (const [name, library] of reading(file, () => forwardersIn(rel(file), texts.get(file)!))) {
    forwarders.set(name, library);
    forwarderFiles.add(rel(file));
  }
}
const forwarderNames = forwarders.size ? new RegExp(`\\b(?:${[...forwarders.keys()].join('|')})\\b`) : undefined;

// Cheap pre-filter: words that any file worth reading contains, including every library name.
const PREFILTER = new RegExp(['jwt', 'jose', 'jwks', 'cookie', 'oidc', ...Object.keys(CAPABILITIES).map((l) => l.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&'))].join('|'), 'i');

// A JWS signed or checked by hand need not contain any of those words.
const handWritten = (text: string) =>
  (/\balg\b/.test(text) && /\b(?:sign|verify|createSign|createVerify|createHmac)\s?\(/.test(text)) ||
  (/\b(?:createVerify|verify\w{0,60})\s?\(/.test(text) && /\.split\(\s?(?:['"`]\.['"`]|\/\\\.\/)|lastIndexOf\(\s?['"`]\.|signing_?input|\bjw[ts]\b/i.test(text));

const sites: Site[] = [];
const cookies: CookieUse[] = [];
const unread: UnreadUse[] = [];
/** library -> files that import it for a value, for libraries whose calls are not read */
const callsNotRead = new Map<string, string[]>();
/** Packages on no list whose name says that they handle JWTs -> files that import them. */
const unlisted = new Map<string, string[]>();
const usedLibraries = new Set<string>();
/** library -> the packages whose sources import it */
const usedIn = new Map<string, Set<string>>();
let filesWithJwt = 0;
/** jsrsasign, when the file does nothing with it but `JWS.sign(...)`, each with a header that was read (FluidFramework). */
const allSignCallsRead = (text: string, found: Site[]) => {
  const calls = text.match(/\bJWS\s*\.\s*\w+/g) ?? [];
  const signs = found.filter((s) => s.role === 'sign' && s.api.includes('hand-written') && s.algorithms.kind === 'literal');
  return calls.length > 0 && calls.every((c) => /sign$/.test(c)) && signs.length === calls.length && !/\b(?:verifyJWT|Signature|KEYUTIL)\b/.test(text);
};
for (const file of readable) {
  if (skipped(rel(file))) continue;
  const text = texts.get(file)!;
  // Cheap pre-filter: skip files that cannot contain anything we look for.
  if (!PREFILTER.test(text) && !forwarderNames?.test(text) && !handWritten(text) && !linked.test(text) && !aliased?.test(text)) continue;
  const a = reading(file, () => analyzeFile(rel(file), text, globals, forwarders, modules.linker(rel(file))));
  if (isExample(rel(file))) {
    if (a.sites.length || a.unread.length || [...a.valueImports].some((l) => CAPABILITIES[l] && !CAPABILITIES[l].calls)) exampleFiles.push(rel(file));
    continue;
  }
  // '@entities/oidc.entity' is a path of the project, not a package: no package.json asks for it.
  for (const name of a.unlisted) if (!dependencies.size || dependencies.has(name) || /['"](?:npm:|jsr:|https?:)/.test(text)) append(unlisted, name, rel(file));
  if (a.libraries.size) filesWithJwt++;
  a.libraries.forEach((l) => {
    usedLibraries.add(l);
    usedIn.set(l, (usedIn.get(l) ?? new Set()).add(packageOf(rel(file))));
  });
  sites.push(...a.sites);
  cookies.push(...a.cookies);
  // A recognised forwarder's own object is read through its callers.
  unread.push(...a.unread.filter((u) => !(u.how === 'handed-out' && forwarderFiles.has(u.file))));
  for (const l of a.valueImports) {
    const cap = CAPABILITIES[l];
    if (cap && !cap.calls && !(l === 'jsrsasign' && allSignCallsRead(text, a.sites))) callsNotRead.set(l, [...(callsNotRead.get(l) ?? []), rel(file)]);
  }
}

// `request.jwtVerify({ ... })` is a call of @fastify/jwt only where that is in use.
if (!usedLibraries.has('@fastify/jwt')) for (let i = sites.length - 1; i >= 0; i--) if (sites[i]!.api.startsWith(FASTIFY_CALL)) sites.splice(i, 1);

// The project's own packages are read where they are.
for (const m of manifests) if (typeof m.json?.name === 'string') unlisted.delete(m.json.name);
for (const [name, files] of unlisted) callsNotRead.set(name, files);
// `export default jwt` is no loss where the files that import it were read.
for (let i = unread.length - 1; i >= 0; i--) if (unread[i]!.how === 'handed-out' && modules.used.has(unread[i]!.file)) unread.splice(i, 1);

// Source files too large to read, reported when they name a JWT library the way an import does.
// Large files are mostly bundles and generated code; warning about every one would bury the rest.
const NAMES_LIBRARY = new RegExp(`['"\`](?:${Object.keys(CAPABILITIES).map((l) => l.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')).join('|')})(?:/[\\w./-]{0,100})?['"\`]`);
const tooLarge = walked.tooLarge
  .filter((f) => !skipped(rel(f)) && !isExample(rel(f)) && (statSync(f).size > 50 * MAX_SOURCE_BYTES || NAMES_LIBRARY.test(readFileSync(f, 'utf8'))))
  .map(rel)
  .sort();
/** Bundles that name a JWT library, or make or check a token by hand. */
const bundles = walked.sources
  .filter((f) => bundled.has(rel(f)) && (includeTests || !isTestFile(rel(f))) && !isExample(rel(f)) && (NAMES_LIBRARY.test(texts.get(f)!) || handWritten(texts.get(f)!)))
  .map(rel)
  .sort();
const bundleReason = 'the file is a bundle or minified code and was not read; it names a JWT library or signs or verifies something';
const tooLargeReason = 'the file is over 1 MB and was not read; it names a JWT library';

// Versions are resolved per package: two packages of one repository can hold
// different versions of the same library, and only one of them may be a blocker.
const declared = declaredLibraries(root, walked.packageJsons);
const versions: LibraryVersion[] = [];
const unversioned = new Map<string, string[]>(); // library -> packages where no version was found
const addVersion = (v: Omit<LibraryVersion, 'packages'>, pkg: string) => {
  const same = versions.find((x) => x.name === v.name && x.version === v.version && x.source === v.source);
  if (same) same.packages.push(pkg || '.');
  else versions.push({ ...v, packages: [pkg || '.'] });
};
for (const [name, pkgs] of usedIn) {
  for (const pkg of [...pkgs].sort()) {
    const v = resolveVersion(root, declared, pkg, name);
    if (v) addVersion(v, pkg);
    else unversioned.set(name, [...(unversioned.get(name) ?? []), pkg || '.']);
  }
}
// Declared somewhere but imported nowhere: reported once, from the first package that declares it.
const declaredUnused: Omit<LibraryVersion, 'packages'>[] = [];
for (const [dir, libs] of declared) {
  for (const name of libs.keys()) {
    // Depending on hono does not mean using its JWT functions.
    if (packageOfLibrary(name) !== name || usedIn.has(name) || declaredUnused.some((v) => v.name === name)) continue;
    const v = resolveVersion(root, declared, dir, name);
    if (v) declaredUnused.push(v);
  }
}
const runtime = nodeRuntime(root, walked);
const findings: Finding[] = [];

// ---- JWT code in other languages ----
// Only JavaScript and TypeScript are read. A Rust addon of the Node.js service, or a Go or Python
// service next to it, that depends on a JWT library does its token work out of sight.
const otherJwt: { file: string; language: OtherLanguage; libraries: string[] }[] = [];
for (const manifest of walked.otherManifests) {
  const file = rel(manifest);
  if (skipped(file) || isExample(file)) continue;
  const found = jwtLibrariesIn(file, readFileSync(manifest, 'utf8'));
  if (found.libraries.length) otherJwt.push({ file, ...found });
}
const otherLanguages = () => [...new Set(otherJwt.map((x) => x.language))].join(' and ');

/**
 * Whether what the library handles is the project's own tokens, as far as its purpose tells: a general
 * JWT library, or a package that is only known by its name. The others check tokens that somebody else issues.
 */
const isOwn = (name: string) => CAPABILITIES[name]?.own ?? !CAPABILITIES[name];

/** Whether the project file lists the path as handling another party's tokens. */
const isForeign = (file: string, name: string) =>
  externalIssuerOf({ file, line: 1, library: name, role: 'config', api: name, algorithms: { kind: 'not-applicable' }, key: 'unknown' }, config) !== undefined;

// ---- verifiers without an algorithm list whose key may be a shared secret ----
// `jwt.verify(token, key)` accepts HMAC tokens when the key is a shared secret and public-key ones when it is a
// public key. Where nothing else in the project uses public-key tokens, taking it for a public key would
// call an HMAC-only project "not ready" (FluidFramework); taking it for a secret could pass one that is not. So it
// counts as not readable, which a declaration settles. Not with jose: without a list it takes an ML-DSA key as well as
// a secret, so neither answer stands in the way.
const showsPublicKey = (s: Site) => {
  const a = s.algorithms;
  if (a.kind === 'literal') return a.values.some((v) => classifyAlg(v) !== 'hmac');
  if (a.kind === 'absent') return s.api !== 'jsonwebtoken.sign' && (s.key === 'jwks' || s.key === 'public-key');
  return a.kind === 'not-applicable' && s.key === 'jwks';
};
if (!sites.some(showsPublicKey)) {
  for (const s of sites) {
    if (s.algorithms.kind === 'absent' && s.key === 'unknown' && s.api !== 'jsonwebtoken.sign' && s.library !== 'jose') {
      s.algorithms = { kind: 'unresolved', why: UNKNOWN_KEY };
    }
  }
}

// ---- algorithms declared in the project file ----
// For a site whose algorithms the code does not state (they come from a caller, configuration
// or the environment), the project file may say what they are and why. The code wins where it
// can be read, and a declaration that matches no site is reported, so a moved line does not
// leave a stale one behind unnoticed.
// The entries were checked against schema/pq-migration.schema.json when the file was read.
const declarations = config.sites ?? [];
const declaredSites: { site: Site; reason: string }[] = [];
declarations.forEach((d, i) => {
  const file = d.file.replaceAll('\\', '/').replace(/^\.\//, '');
  const label = `${flag('--config') ?? 'pq-migration.json'} sites[${i}]`;
  const hits = sites.filter((s) => s.file === file && (d.line === undefined || s.line === d.line) && (d.api === undefined || s.api === d.api));
  const earlier = hits.filter((h) => declaredSites.some((x) => x.site === h));
  const open = hits.filter((s) => s.algorithms.kind === 'unresolved');
  for (const s of open) {
    s.algorithms = { kind: 'literal', values: [...new Set(d.algorithms)], declared: d.reason.trim() };
    declaredSites.push({ site: s, reason: d.reason.trim() });
  }
  const target = `${file}${d.line ? `:${d.line}` : ''}${d.api ? ` (${d.api})` : ''}`;
  // A library function that is handed on where it cannot be followed: the declaration says what the calls use.
  const uses = hits.length ? [] : unread.filter((u) => u.file === file && (d.line === undefined || u.line === d.line));
  for (const u of uses) {
    const site: Site = {
      file, line: u.line, library: u.library, role: /sign/i.test(u.fn) ? 'sign' : 'verify', api: u.fn === '*' ? u.library : `${u.library} ${u.fn}`,
      algorithms: { kind: 'literal', values: [...new Set(d.algorithms)], declared: d.reason.trim() }, key: 'unknown',
    };
    sites.push(site);
    declaredSites.push({ site, reason: d.reason.trim() });
    unread.splice(unread.indexOf(u), 1);
  }
  // A library whose calls are not read, or a manifest of another language: the declaration speaks for the whole file.
  const whole = d.line === undefined ? [
    ...[...callsNotRead].filter(([name, files]) => isOwn(name) && files.includes(file)).map(([name]) => name),
    ...otherJwt.filter((x) => x.file === file).flatMap((x) => x.libraries),
  ].filter((name) => d.api === undefined || d.api === name) : [];
  for (const name of whole) {
    const site: Site = { file, line: 1, library: name, role: 'config', api: name, algorithms: { kind: 'literal', values: [...new Set(d.algorithms)], declared: d.reason.trim() }, key: 'unknown' };
    sites.push(site);
    declaredSites.push({ site, reason: d.reason.trim() });
    const files = callsNotRead.get(name)?.filter((f) => f !== file);
    if (files?.length) callsNotRead.set(name, files);
    else callsNotRead.delete(name);
  }
  if (whole.length) for (let k = otherJwt.length - 1; k >= 0; k--) if (otherJwt[k]!.file === file) otherJwt.splice(k, 1);
  if (!hits.length && !uses.length && !whole.length) {
    findings.push({
      level: 'warning',
      rule: 'declaration-unused',
      where: label,
      message: `Declares ${d.algorithms.join(', ')} for ${target}, but no sign or verify site was read there. If the code moved, update the declaration.`,
    });
  }
  for (const s of earlier) {
    findings.push({
      level: 'warning',
      rule: 'declaration-not-applied',
      where: `${s.file}:${s.line}`,
      message: `${label} declares ${d.algorithms.join(', ')} here, but an earlier entry already declared this site; this one is ignored.`,
    });
  }
  for (const s of hits.filter((h) => !open.includes(h) && !earlier.includes(h))) {
    const a = s.algorithms;
    const stated = a.kind === 'literal' ? `states ${a.values.join(', ')}` : a.kind === 'absent' ? 'has no algorithm list' : a.kind === 'inherited' ? 'takes its algorithms from module configuration' : 'has no algorithm setting';
    findings.push({
      level: a.kind === 'literal' && a.values.join() === d.algorithms.join() ? 'info' : 'warning',
      rule: 'declaration-not-applied',
      where: `${s.file}:${s.line}`,
      message: `${label} declares ${d.algorithms.join(', ')} here, but the code ${stated}. A declaration applies only where the algorithms are set but could not be read; this one is ignored.`,
    });
  }
});
for (const { site: s, reason } of declaredSites) {
  findings.push({
    level: 'info',
    rule: 'algorithms-declared',
    where: `${s.file}:${s.line}`,
    message: `${s.api}: ${s.algorithms.kind === 'literal' ? s.algorithms.values.join(', ') : ''} taken from the project file, not from the code. Reason given: ${reason}`,
  });
}

// ---- how each site is classified ----
type SiteClass = 'hmac' | 'asymmetric' | 'pq-ready' | 'no-allowlist' | 'unresolved' | 'inherited' | 'n/a';
function classify(s: Site): SiteClass {
  const a: Algorithms = s.algorithms;
  // No allowlist concept: a JWKS-backed verifier is public-key by construction;
  // anything else (an empty module registration) carries no information.
  if (a.kind === 'not-applicable') return s.key === 'jwks' ? 'asymmetric' : 'n/a';
  if (a.kind === 'inherited') return 'inherited';
  // Not HMAC even when the key is named like a secret: a helper that takes its options from the
  // caller often takes a PEM key under the same name, and jsonwebtoken reads a string key as a
  // private key before it falls back to a secret (n8n's JWT node, directus's JWT operation).
  if (a.kind === 'unresolved') return 'unresolved';
  if (a.kind === 'absent') {
    // No allowlist. With a shared secret this is HMAC by default; with a
    // public key or JWKS the library picks from the key type.
    // jsonwebtoken signs with HS256 unless told otherwise (sign.js: `options.algorithm || 'HS256'`).
    if (s.api === 'jsonwebtoken.sign') return 'hmac';
    return s.key === 'secret' ? 'hmac' : 'no-allowlist';
  }
  const classes = a.values.map(classifyAlg);
  if (classes.includes('pq')) return 'pq-ready';
  if (classes.every((c) => c === 'hmac')) return 'hmac';
  return 'asymmetric';
}
const classified = sites.map((s) => ({ site: s, cls: classify(s), external: externalIssuerOf(s, config) }));
const count = (c: SiteClass) => classified.filter((x) => x.cls === c).length;
const hasAsymmetric = classified.some((x) => x.cls === 'asymmetric' || x.cls === 'no-allowlist' || x.cls === 'pq-ready');
const onlyHmac = sites.length > 0 && classified.every((x) => x.cls === 'hmac' || x.cls === 'inherited' || x.cls === 'n/a') &&
  classified.some((x) => x.cls === 'hmac');
// Blockers are raised only when public-key JWT use was actually seen. If the
// code could not be read, the same facts are reported as warnings.
const undetermined = !hasAsymmetric && !onlyHmac;
const gate: Level = hasAsymmetric ? 'blocker' : onlyHmac ? 'info' : 'warning';
// Packages with a public-key site of their own. A library that cannot handle ML-DSA only
// blocks where such a site exists: jsonwebtoken in an HMAC-only service is not in the way.
const publicKeyPackages = new Set(
  classified.filter((x) => x.cls === 'asymmetric' || x.cls === 'no-allowlist' || x.cls === 'pq-ready').map((x) => packageOf(x.site.file) || '.'),
);

// ---- rule: verifier library cannot accept ML-DSA ----
// Whether a JWT library a package depends on can handle ML-DSA, as far as it was measured.
const primitiveSupport = (lib: string, version: string): 'yes' | 'no' | 'untested' => {
  const cap = CAPABILITIES[lib];
  if (!cap) return 'untested';
  if (cap.mlDsa === 'yes' && cap.since) return (compareVersions(version, cap.since) ?? 0) < 0 ? 'no' : 'yes';
  return cap.mlDsa;
};
const describe = (u: Underneath) => `${u.library}@${u.version}${u.path.length > 1 ? ` (through ${u.path.slice(1).join(', ')})` : ''}`;
const wsAbove = workspaceAbove(root)?.dir;
const dirOf = (pkg: string) => (pkg === '.' ? '' : pkg);
for (const v of declaredUnused.sort((a, b) => a.name.localeCompare(b.name))) {
  if (!CAPABILITIES[v.name]) continue;
  findings.push({ level: 'info', rule: 'library-declared-unused', where: `${v.name}@${v.version} (${v.source})`, message: 'Declared as a dependency but no import was found in the scanned sources.' });
}
for (const name of [...usedLibraries].sort()) {
  const cap = CAPABILITIES[name];
  if (!cap) continue;
  const resolved: (LibraryVersion | undefined)[] = versions.filter((x) => x.name === name);
  if (unversioned.has(name)) resolved.push(undefined);
  // Name the packages only when they disagree; otherwise the version speaks for all of them.
  const several = resolved.length > 1;
  for (const v of resolved) {
    const inPackages = several ? ` in ${(v ? v.packages : unversioned.get(name)!).join(', ')}` : '';
    const where = (v ? `${name}@${v.version} (${v.source})` : `${name} (version not found)`) + inPackages;
    const inPkgs = v ? v.packages : unversioned.get(name)!;
    let supports: 'yes' | 'no' | 'untested' = cap.mlDsa;
    if (cap.mlDsa === 'yes' && cap.sinceMajor && v && v.major < cap.sinceMajor) supports = 'no';
    // An older major is already a definite no; the exact version only refines the rest.
    if (supports === 'yes' && cap.since && v) {
      const cmp = compareVersions(v.version, cap.since);
      // A declared range only gives a lower bound; what is installed may be newer.
      if (cmp === undefined || (cmp < 0 && v.source === 'declared range')) supports = 'untested';
      else if (cmp < 0) supports = 'no';
    }
    if (cap.mlDsa === 'yes' && !v) supports = 'untested';
    // Where a dependency does the verifying (openid-client 6 through oauth4webapi), its locked
    // version decides; without a lockfile entry for it, nothing can be said.
    let through = '';
    const via = v ? cap.verifiesThrough?.[v.major] : undefined;
    if (v && via) {
      const graph = lockGraphFor(root, dirOf(v.packages[0]!), wsAbove);
      const u = graph ? jwtUnderneath(graph, name, v.version).find((x) => x.library === via) : undefined;
      if (u) {
        through = ` Here it works through ${via} ${u.version}.`;
        const s = primitiveSupport(via, u.version);
        if (supports === 'yes' && s !== 'yes') supports = s;
      } else if (supports === 'yes') {
        supports = 'untested';
        through = ` The version of ${via} it uses was not found in a lockfile.`;
      }
    }
    if (supports === 'no') {
      const elsewhere = gate === 'blocker' && !inPkgs.some((p) => publicKeyPackages.has(p));
      // A library whose calls are read, and whose every read call in these packages uses a shared
      // secret, is not in the way of a public-key site of another library beside it. A call with a
      // key named like a secret but algorithms that could not be read is left to its own warning,
      // which already keeps readiness open.
      const own = classified.filter((x) => x.site.library === name && inPkgs.includes(packageOf(x.site.file) || '.'));
      const open = own.filter((x) => x.cls === 'unresolved' && x.site.key === 'secret');
      const secretOnly =
        gate === 'blocker' && !elsewhere && cap.calls === 'read' && own.length > 0 &&
        own.every((x) => x.cls === 'hmac' || x.cls === 'n/a' || open.includes(x)) &&
        !unread.some((u) => u.library === name && inPkgs.includes(packageOf(u.file) || '.'));
      const why = elsewhere
        ? ' Not counted as a blocker: no public-key site was read in the package that uses it.'
        : secretOnly && open.length
          ? ` Not counted as a blocker: every call of it that was read uses a shared secret, except where the algorithms could not be read and the key is named like a secret (${open.map((x) => `${x.site.file}:${x.site.line}`).slice(0, 3).join(', ')}); check ${open.length > 1 ? 'those' : 'that one'}.`
          : secretOnly
            ? ' Not counted as a blocker: every call of it that was read uses a shared secret.'
            : '';
      findings.push({
        level: elsewhere || secretOnly ? 'warning' : gate,
        rule: 'verifier-cannot-accept-ml-dsa',
        where,
        message: `${cap.note}${cap.tested ? ` Measured on ${cap.tested}.` : ''}${through}${why}`,
        packages: inPkgs,
      });
    } else if (supports === 'untested') {
      findings.push({ level: 'warning', rule: 'verifier-untested', where, message: `${cap.note}${through}` });
    } else {
      findings.push({ level: 'info', rule: 'verifier-can-accept-ml-dsa', where, message: `${cap.note}${through}` });
    }
  }
}

// ---- what packages use underneath, from the lockfile ----
// A listed library whose calls are not read and that was not measured: say what it verifies with.
for (const v of versions) {
  const cap = CAPABILITIES[v.name];
  if (!cap || cap.mlDsa !== 'untested' || cap.calls === 'read') continue;
  const graph = lockGraphFor(root, dirOf(v.packages[0]!), wsAbove);
  const under = graph ? jwtUnderneath(graph, v.name, v.version) : [];
  if (!under.length) continue;
  const cannot = under.filter((u) => primitiveSupport(u.library, u.version) === 'no');
  findings.push({
    level: cannot.length ? 'warning' : 'info',
    rule: 'library-underneath',
    where: `${v.name}@${v.version} (${v.source})`,
    message: `${v.name} works through ${under.map(describe).join(', ')}.${cannot.length ? ` ${cannot.map((u) => `${u.library} ${u.version}`).join(' and ')} cannot handle ML-DSA as measured, so ${v.name} most likely cannot either.` : ''} Read from the lockfile; which of these it uses for a given call is not known.`,
    packages: v.packages,
  });
}
// Packages on no list that reach a JWT library: possible blind spots. The project's own
// workspace packages are read directly and are left out, and so are the listed libraries.
const ownNames = new Set(
  walked.packageJsons.map((p) => {
    try {
      return String(JSON.parse(readFileSync(p, 'utf8')).name ?? '');
    } catch {
      return '';
    }
  }),
);
const underneathByPackage = new Map<string, Underneath[]>();
for (const file of walked.sources) {
  if (skipped(rel(file))) continue;
  const pkgDir = packageOf(rel(file));
  for (const name of importedPackages(texts.get(file)!)) {
    if (underneathByPackage.has(name) || ownNames.has(name) || CAPABILITIES[name] || JWT_PRIMITIVES.has(name) || name.startsWith('@types/')) continue;
    const graph = lockGraphFor(root, pkgDir, wsAbove);
    const found = new Map<string, Underneath>();
    for (const version of graph?.versionsOf(name) ?? []) for (const u of jwtUnderneath(graph!, name, version)) if (!found.has(u.library)) found.set(u.library, u);
    underneathByPackage.set(name, [...found.values()]);
  }
}
const withJwt = [...underneathByPackage].filter(([, u]) => u.length).sort((a, b) => a[0].localeCompare(b[0]));
if (withJwt.length) {
  const shown = withJwt.slice(0, 15).map(([name, u]) => `${name} (${u.map((x) => `${x.library} ${x.version}${x.path.length > 1 ? ` via ${x.path[1]!.replace(/@[^@]+$/, '')}` : ''}`).join(', ')})`);
  findings.push({
    level: 'info',
    rule: 'packages-with-jwt-underneath',
    where: `${withJwt.length} imported package${withJwt.length > 1 ? 's' : ''}`,
    message: `These packages are imported and depend on a JWT library, so they may sign or verify tokens in calls that are not read: ${shown.join('; ')}${withJwt.length > 15 ? `; and ${withJwt.length - 15} more` : ''}. Many are clients of another service (cloud SDKs signing service-account assertions); check the ones that handle this project's own tokens.`,
  });
}

// ---- rule: runtime ----
const pins = runtime.filter((h) => h.kind === 'pin');
const ranges = runtime.filter((h) => h.kind === 'range');
const list = (hs: typeof runtime) => hs.slice(0, 4).map((h) => `${h.source}: ${h.raw}`).join('; ') + (hs.length > 4 ? `; and ${hs.length - 4} more` : '');
const badPins = pins.filter((h) => runtimeHasMlDsa(h) === false);
const unknownPins = pins.filter((h) => runtimeHasMlDsa(h) === undefined);
const lowRanges = ranges.filter((h) => runtimeHasMlDsa(h) === false);
// A pin counts against the packages it applies to (see pinApplies). An old pin in
// a package that handles no JWTs says nothing about the ones that do.
const sitePackages = [...new Set(sites.map((s) => packageOf(s.file)))].sort();
const dirsWithSources = new Set(walked.sources.map((f) => packageOf(rel(f))));
const badByPackages = new Map<string, { pins: typeof runtime; packages: string[] }>();
for (const pin of badPins) {
  // With no site at all there is nothing to attribute to: report it for the project.
  const applies = sitePackages.length ? pinApplies(pin, sitePackages, packageDirs, dirsWithSources) : [''];
  const key = applies.join('|');
  const group = badByPackages.get(key) ?? { pins: [], packages: applies.map((d) => d || '.') };
  group.pins.push(pin);
  badByPackages.set(key, group);
}
for (const { pins: group, packages: applies } of badByPackages.values()) {
  if (applies.length === 0) {
    findings.push({ level: 'info', rule: 'runtime-old-elsewhere', where: list(group), message: 'Pinned to a Node.js version without ML-DSA, in a package where no JWT site was read. Not counted against the packages that have them.' });
    continue;
  }
  const partial = sitePackages.length > 1 && applies.length < sitePackages.length;
  const elsewhere = gate === 'blocker' && !applies.some((d) => publicKeyPackages.has(d));
  findings.push({
    level: elsewhere ? 'warning' : gate,
    rule: 'runtime-lacks-ml-dsa',
    where: list(group) + (partial ? ` in ${applies.join(', ')}` : ''),
    message: `Pinned to a Node.js version without ML-DSA in node:crypto (needs 24.7 or later).${elsewhere ? ' Not counted as a blocker: no public-key site was read in the package it applies to.' : ''}`,
    packages: applies,
  });
}
if (lowRanges.length) {
  findings.push({ level: 'info', rule: 'runtime-range-allows-old-node', where: list(lowRanges), message: 'The declared range allows Node.js versions without ML-DSA. This is a lower bound, not what actually runs.' });
}
if (walked.sources.length > 0 && (pins.length === 0 || (unknownPins.length === pins.length && !badPins.length))) {
  findings.push({ level: onlyHmac ? 'info' : 'warning', rule: 'runtime-unknown', where: unknownPins.length ? list(unknownPins) : '(project)', message: 'Could not tell which Node.js version runs in production. ML-DSA needs 24.7 or later.' });
}

// ---- rules per call site ----
// Library functions the code refers to but that were not read as a call: a blind spot.
const HOW: Record<UnreadUse['how'], string> = {
  'handed-out': 'handed out in an object or list',
  passed: 'passed to another function',
  stored: 'stored in a variable or property',
  other: 'used',
};
const unreadWhat = (u: UnreadUse) => (u.fn === '*' ? `the ${u.library} module` : `${u.library} ${u.fn}`);
const unreadReason = (u: UnreadUse) => `${unreadWhat(u)} is ${HOW[u.how]} here, so the calls made through it are not read`;
// A library that signs or verifies tokens in calls that are not read: also a blind spot.
const notReadReason = (name: string) => `${name} ${CAPABILITIES[name] ? CAPABILITIES[name].role ?? 'signs or verifies tokens' : 'handles JWTs, going by its name'}; its calls are not read, so what it signs or verifies with is not judged`;
for (const [name, files] of [...callsNotRead].sort((a, b) => a[0].localeCompare(b[0]))) {
  findings.push({
    level: 'warning',
    rule: 'library-calls-not-read',
    where: `${files[0]}${files.length > 1 ? ` (+${files.length - 1} more)` : ''}`,
    message: `${notReadReason(name)}. Check these uses by hand.`,
    packages: [...new Set(files.map((f) => packageOf(f) || '.'))],
  });
}
for (const r of otherJwt) {
  findings.push({
    level: 'warning',
    rule: 'jwt-outside-javascript',
    where: r.file,
    message: `${r.language} code here depends on ${r.libraries.join(', ')}, a JWT library. Only JavaScript and TypeScript are read, so what the ${r.language} code signs or verifies with is not judged. Check it by hand.`,
    packages: [packageOf(r.file) || '.'],
  });
}
if (exampleFiles.length) {
  findings.push({
    level: 'info',
    rule: 'example-code-left-out',
    where: `${exampleFiles[0]}${exampleFiles.length > 1 ? ` (+${exampleFiles.length - 1} more)` : ''}`,
    message: `Example code that handles JWTs is not counted in the verdict or the gate. Run pqrollout on its directory to check it, or use --include-tests to count it.`,
  });
}
if (testSupport.size) {
  const files = [...testSupport].sort();
  findings.push({
    level: 'info',
    rule: 'test-support-skipped',
    where: `${files[0]}${files.length > 1 ? ` (+${files.length - 1} more)` : ''}`,
    message: `Imported only by tests, so read as test code and left out: ${files.slice(0, 5).join(', ')}${files.length > 5 ? ', ...' : ''}. Use --include-tests to read them.`,
  });
}
for (const f of bundles) {
  findings.push({
    level: 'info',
    rule: 'bundle-not-read',
    where: f,
    message: `Not judged: ${bundleReason}. Its sources are what counts; if they are not in this repository, check it by hand.`,
    packages: [packageOf(f) || '.'],
  });
}
for (const f of tooLarge) {
  findings.push({
    level: 'warning',
    rule: 'file-too-large',
    where: f,
    message: `Not judged: ${tooLargeReason}. Check it by hand.`,
    packages: [packageOf(f) || '.'],
  });
}
for (const u of unread) {
  findings.push({
    level: 'warning',
    rule: 'library-use-not-read',
    where: `${u.file}:${u.line}`,
    message: `${unreadReason(u)} (${u.text}). Check where it ends up; the detector cannot tell what those calls sign or verify with.`,
  });
}

for (const { site: s, cls } of classified) {
  const where = `${s.file}:${s.line}`;
  if (cls === 'no-allowlist' && s.role !== 'sign' && s.role !== 'issue') {
    findings.push({ level: 'warning', rule: 'no-algorithm-allowlist', where, message: `${s.api} verifies without an explicit algorithm list, so there is no place to add or later remove an algorithm.` });
  }
  if (cls === 'unresolved' && s.algorithms.kind === 'unresolved') {
    findings.push({ level: 'warning', rule: 'algorithms-not-readable', where, message: s.algorithms.why === UNKNOWN_KEY
      ? `${s.api}: ${UNKNOWN_KEY}. If you know which algorithms its tokens use (HS256 with a shared secret), declare them under "sites" in pq-migration.json.`
      : `${s.api}: ${s.algorithms.why}. ${notReadableAdvice(s)} If you know the value in use, declare it under "sites" in pq-migration.json.` });
  }
  if (cls === 'asymmetric' && s.algorithms.kind === 'not-applicable') {
    findings.push({ level: 'info', rule: 'classical-verifier', where, message: `${s.api} verifies against a JWKS and has no algorithm setting of its own.` });
  }
  if (s.role === 'issue' && s.algorithms.kind === 'literal') {
    findings.push({ level: 'info', rule: cls === 'pq-ready' ? 'issuer-allows-ml-dsa' : 'classical-issuer', where, message: `${s.api} allows ${s.algorithms.values.join(', ')}. This is the set the issuer may sign ID tokens with; clients that ask for one of them get it. Per-client settings and access-token signing were not read.` });
  } else if (cls === 'asymmetric' && s.algorithms.kind === 'literal') {
    findings.push({ level: 'info', rule: s.role === 'sign' ? 'classical-signer' : 'classical-verifier', where, message: `${s.api} uses ${s.algorithms.values.join(', ')}. This is a ${s.role === 'sign' ? 'producer' : 'consumer'} that the migration has to move.` });
  }
  if (cls === 'pq-ready' && s.role !== 'issue' && s.algorithms.kind === 'literal') {
    findings.push({ level: 'info', rule: 'accepts-ml-dsa', where, message: `${s.api} lists ${s.algorithms.values.join(', ')}.` });
  }
}

// ---- rule: tokens in cookies (one finding per file) ----
const cookieFiles = new Map<string, CookieUse[]>();
for (const c of cookies) cookieFiles.set(c.file, [...(cookieFiles.get(c.file) ?? []), c]);
for (const [file, uses] of cookieFiles) {
  const names = [...new Set(uses.map((u) => u.name.replace(/\s+/g, ' ').slice(0, 40)))].slice(0, 3).join(', ');
  findings.push({
    level: hasAsymmetric ? 'warning' : 'info',
    rule: 'token-in-cookie',
    where: `${file}:${uses[0]!.line}${uses.length > 1 ? ` (+${uses.length - 1} more)` : ''}`,
    message: `A token appears to travel in a cookie (${names}). If it is a JWT: ML-DSA-65 and ML-DSA-87 tokens do not fit in one 4,096-byte cookie, ML-DSA-44 only with small claims. Matched on names; it may be an opaque session id.`,
  });
}

// ---- verdict ----
// The project's own verifiers whose written list has no ML-DSA algorithm.
const classicalOnly = classified.filter(
  (x) => !x.external && x.cls === 'asymmetric' && (x.site.role === 'verify' || x.site.role === 'config') &&
    x.site.algorithms.kind === 'literal' && !x.site.algorithms.values.some((v) => classifyAlg(v) === 'pq'),
);
/** A wrong path, or a project in another language that names no JWT library this tool knows. */
const nothingToRead = walked.sources.length === 0 && !otherJwt.length && !declaredSites.length;
let verdict: string;
if (sites.length === 0 && usedLibraries.size === 0 && otherJwt.length) {
  verdict = `No JWT handling found in the JavaScript or TypeScript sources, but ${otherLanguages()} code here depends on a JWT library and is not read. Readiness is not established.`;
} else if (sites.length === 0 && usedLibraries.size === 0 && !callsNotRead.size) {
  verdict = nothingToRead
    ? 'No JavaScript or TypeScript file was found here, and nothing else is read. This says nothing about the project.'
    : 'No JWT handling found in the JavaScript and TypeScript files here. Code in other languages is not read.';
} else if (sites.length === 0 && callsNotRead.size) {
  const names = [...callsNotRead.keys()].sort();
  verdict = `No call site the detector reads was found, but ${names.join(', ')} ${names.length > 1 ? 'sign or verify' : 'signs or verifies'} tokens in calls that are not read. Readiness is not established.`;
} else if (onlyHmac) {
  verdict = 'Only HMAC (shared-secret) JWTs were found. These use no public-key signature, so the ML-DSA migration does not apply to them.';
} else if (undetermined && !sites.length) {
  verdict = `A JWT library is used in ${unread.length > 1 ? `${unread.length} places` : 'a place'} where its calls could not be followed${unread[0] ? ` (${unread[0].file}:${unread[0].line}${unread.length > 1 ? ', ...' : ''})` : ''}. Readiness is not established.`;
} else if (undetermined) {
  verdict = 'Could not tell from the code whether public-key JWTs are used: the algorithms or keys come from configuration. If they are, the warnings below are blockers.';
} else if (findings.some((f) => f.level === 'blocker')) {
  verdict = 'Not ready to accept ML-DSA tokens. Resolve the blockers before the issuer changes its signing algorithm.';
} else if (classicalOnly.length) {
  // Nothing has to be upgraded, but these verifiers would still reject an ML-DSA token.
  const shown = classicalOnly.slice(0, 3).map((x) => `${x.site.file}:${x.site.line}`).join(', ');
  const one = classicalOnly.length === 1;
  verdict = `Not ready to accept ML-DSA tokens: ${one ? "a verifier of the project's own lists" : `${classicalOnly.length} of the project's own verifiers list`} only classical algorithms (${shown}${classicalOnly.length > 3 ? ', ...' : ''}). No library or runtime is in the way; add the target algorithm to ${one ? 'its list' : 'their lists'} before the issuer changes its signing algorithm.`;
} else if (count('unresolved') + count('no-allowlist') > 0) {
  verdict = 'No blocker found, but the algorithms of some sites could not be read, or some verifiers have no allowlist. Readiness is not established.';
} else {
  verdict = 'No blocker found in the scanned sources.';
}
// Libraries that sign or verify in calls that are not read are outside every verdict above.
if (callsNotRead.size && sites.length > 0) {
  const names = [...callsNotRead.keys()].sort();
  verdict += ` ${names.join(', ')} also ${names.length > 1 ? 'sign or verify' : 'signs or verifies'} tokens in calls that are not read; this verdict does not cover ${names.length > 1 ? 'them' : 'it'}.`;
}

if (otherJwt.length && (sites.length > 0 || usedLibraries.size > 0)) {
  verdict += ` ${otherLanguages()} code (${otherJwt.slice(0, 5).map((r) => r.file).join(', ')}${otherJwt.length > 5 ? ', ...' : ''}) also depends on a JWT library and is not read; this verdict does not cover it.`;
}

if (tooLarge.length) {
  verdict += ` ${tooLarge.length > 1 ? `${tooLarge.length} source files` : 'One source file'} over 1 MB (${tooLarge.slice(0, 3).join(', ')}${tooLarge.length > 3 ? ', ...' : ''}) ${tooLarge.length > 1 ? 'were' : 'was'} not read; this verdict does not cover ${tooLarge.length > 1 ? 'them' : 'it'}.`;
}

// ---- per package ----
// A repository often holds several packages that handle JWTs for unrelated
// reasons. One verdict for all of them hides the ones that could be read.
type PackageVerdict = 'public-key' | 'hmac-only' | 'undetermined';
interface PackageSummary {
  package: string;
  sites: number;
  byClass: Partial<Record<SiteClass, number>>;
  verdict: PackageVerdict;
}
const byPackage = new Map<string, SiteClass[]>();
for (const { site, cls } of classified) {
  const p = packageOf(site.file);
  byPackage.set(p, [...(byPackage.get(p) ?? []), cls]);
}
const packages: PackageSummary[] = [...byPackage.entries()]
  .map(([p, classes]) => {
    const byClass: Partial<Record<SiteClass, number>> = {};
    for (const c of classes) byClass[c] = (byClass[c] ?? 0) + 1;
    const publicKey = classes.some((c) => c === 'asymmetric' || c === 'no-allowlist' || c === 'pq-ready');
    const hmacOnly = !publicKey && classes.some((c) => c === 'hmac') && classes.every((c) => c === 'hmac' || c === 'inherited' || c === 'n/a');
    return { package: p || '.', sites: classes.length, byClass, verdict: (publicKey ? 'public-key' : hmacOnly ? 'hmac-only' : 'undetermined') as PackageVerdict };
  })
  .sort((a, b) => a.package.localeCompare(b.package));
if (undetermined && packages.length > 1 && packages.some((p) => p.verdict !== 'undetermined')) {
  verdict += ' This holds for the repository as a whole; some packages could be read, see BY PACKAGE.';
}

const workspace = workspaceAbove(root);
const summary = {
  root,
  /** Set when the directory is a member of a workspace above it, whose lockfile was read for versions. */
  workspaceRoot: workspace?.dir,
  filesScanned: walked.sources.length,
  filesWithJwt,
  sites: sites.length,
  byClass: {
    hmac: count('hmac'),
    asymmetric: count('asymmetric'),
    pqReady: count('pq-ready'),
    noAllowlist: count('no-allowlist'),
    unresolved: count('unresolved'),
    inherited: count('inherited'),
    notApplicable: count('n/a'),
  },
  /** Sites whose algorithms come from the project file; counted in byClass by what was declared. */
  declared: declaredSites.length,
  cookies: cookies.length,
  verdict,
};

// ---- stage gate ----
// --package limits the gate to the named packages. The whole directory is still
// read, so a version locked at the workspace root is still found.
const wanted = flagAll('--package').map((d) => d.replaceAll('\\', '/').replace(/^\.\//, '').replace(/\/+$/, '') || '.');
for (const d of wanted) {
  if (!packageDirs.includes(d === '.' ? '' : d)) {
    console.error(`--package ${d}: no package.json at that path under ${root}`);
    process.exit(2);
  }
}
const selected = wanted.length ? new Set(wanted) : undefined;
let gateResult: GateResult | undefined;
let gateByPackage: { package: string; applicable: boolean; passed: boolean; violations: number; unverified: number }[] | undefined;
if (stage) {
  const configured = config.baseline ? resolve(root, config.baseline) : undefined;
  const baselineFile = flag('--baseline') ?? (configured && existsSync(configured) ? configured : undefined);
  let baseline: Baseline | undefined;
  if (baselineFile) {
    try {
      baseline = JSON.parse(readFileSync(resolve(baselineFile), 'utf8')) as Baseline;
    } catch (e) {
      console.error(`Cannot read baseline ${baselineFile}: ${(e as Error).message}`);
      process.exit(2);
    }
    const problems = validate(baseline, loadSchema('pq-baseline.schema.json'));
    if (problems.length) {
      for (const p of problems) console.error(`baseline ${baselineFile}: ${p}`);
      process.exit(2);
    }
  }
  // The gate for a set of packages: their sites, the library blockers of the
  // versions they hold, and the runtime pins that apply to them.
  const gateFor = (only?: Set<string>) =>
    evaluate(
      {
        stage,
        target,
        sites: only ? classified.filter((x) => only.has(packageOf(x.site.file) || '.')) : classified,
        unread: [
          // A gate that read nothing must not look like one that found nothing wrong.
          ...(nothingToRead ? [{ where: '(project)', reason: 'no JavaScript or TypeScript file was found under this directory', ...(allowUnjudged ? {} : { fails: true }) }] : []),
          ...[...callsNotRead].flatMap(([name, files]) => {
            const kept = only ? files.filter((f) => only.has(packageOf(f) || '.')) : files;
            const entry = (list: string[], fails: boolean) => (list.length ? [{ where: `${list[0]}${list.length > 1 ? ` (+${list.length - 1} more)` : ''}`, reason: notReadReason(name), ...(fails ? { fails: true } : {}) }] : []);
            if (!isOwn(name) || allowUnjudged) return entry(kept, false);
            const foreign = kept.filter((f) => isForeign(f, name));
            // One entry per file: each needs its own declaration.
            return [...kept.filter((f) => !foreign.includes(f)).flatMap((f) => entry([f], true)), ...entry(foreign, false)];
          }),
          ...(only ? unread.filter((u) => only.has(packageOf(u.file) || '.')) : unread).map((u) => ({ where: `${u.file}:${u.line}`, reason: unreadReason(u), ...(allowUnjudged ? {} : { fails: true }) })),
          ...otherJwt
            .filter((r) => !only || only.has(packageOf(r.file) || '.'))
            .map((r) => ({ where: r.file, reason: `${r.language} code depends on ${r.libraries.join(', ')}; it is not read`, ...(allowUnjudged || isForeign(r.file, r.libraries[0]!) ? {} : { fails: true }) })),
          ...tooLarge.filter((f) => !only || only.has(packageOf(f) || '.')).map((f) => ({ where: f, reason: tooLargeReason })),
          ...bundles.filter((f) => !only || only.has(packageOf(f) || '.')).map((f) => ({ where: f, reason: bundleReason })),
        ],
        blockers: findings.filter(
          (f) =>
            f.level === 'blocker' &&
            (f.rule === 'runtime-lacks-ml-dsa' || f.rule === 'verifier-cannot-accept-ml-dsa') &&
            (!only || !f.packages || f.packages.some((p) => only.has(p))),
        ),
        baseline,
      },
      strict,
      allowUnjudged,
    );
  gateResult = gateFor(selected);
  // With several packages in play, say which of them hold the gate back.
  const inPlay = packages.filter((p) => !selected || selected.has(p.package));
  if (inPlay.length > 1) {
    gateByPackage = inPlay.map((p) => {
      const g = gateFor(new Set([p.package]));
      return { package: p.package, applicable: g.applicable, passed: g.passed, violations: g.violations.length, unverified: g.unverified.length };
    });
  }
  const out = flag('--write-baseline');
  const kept = selected ? sites.filter((x) => selected.has(packageOf(x.file) || '.')) : sites;
  if (out && gateResult.passed) writeFileSync(resolve(out), JSON.stringify(toBaseline(stage, target, kept), null, 2) + '\n');
}

if (asJson) {
  console.log(JSON.stringify({ schemaVersion: 1, summary, packages, gate: gateResult, gateByPackage, gatePackages: wanted.length ? wanted : undefined, versions, runtime, findings, sites, cookies }, null, 2));
} else {
  const order: Level[] = ['blocker', 'warning', 'info'];
  console.log(`pqrollout check  ${root}`);
  if (workspace) console.log(`member of the workspace at ${workspace.dir}: library versions are read from its lockfile`);
  console.log(`${summary.filesScanned} source files, ${filesWithJwt} import a JWT library, ${sites.length} sign/verify sites`);
  console.log(`sites: ${Object.entries(summary.byClass).filter(([, n]) => n).map(([k, n]) => `${k}=${n}`).join(', ') || 'none'}${declaredSites.length ? ` (${declaredSites.length} with algorithms declared in the project file)` : ''}`);
  console.log('');
  console.log(`VERDICT: ${verdict}`);
  if (packages.length > 1) {
    const label: Record<PackageVerdict, string> = {
      'public-key': 'public-key JWTs: the migration applies',
      'hmac-only': 'HMAC only: the migration does not apply',
      undetermined: 'could not be read',
    };
    console.log('');
    console.log(`BY PACKAGE (${packages.length})`);
    for (const p of packages) {
      const counts = Object.entries(p.byClass).map(([k, n]) => `${k}=${n}`).join(', ');
      console.log(`  ${p.package}  ${label[p.verdict]}  (${counts})`);
    }
  }
  for (const level of order) {
    const list = findings.filter((f) => f.level === level);
    if (!list.length) continue;
    console.log('');
    console.log(`${level.toUpperCase()} (${list.length})`);
    for (const f of list) console.log(`  [${f.rule}] ${f.where}\n      ${f.message}`);
  }
}

if (gateResult && !asJson) {
  const g = gateResult;
  console.log('');
  console.log(`STAGE GATE  ${g.stage}, target ${g.target}${wanted.length ? `, package ${wanted.join(', ')}` : ''}: ${!g.passed ? 'FAIL' : g.applicable ? 'PASS' : 'NOT APPLICABLE'}`);
  const failing = g.unverified.filter((u) => u.fails);
  if (nothingToRead) console.log('  Nothing was read, so there is nothing to judge. Check the path; only JavaScript and TypeScript are read.');
  else if (!g.applicable && failing.length) console.log("  No public-key JWT site of the project's own was read, but some sites could not be read, so it cannot pass.");
  else if (!g.applicable && !g.passed) console.log("  No public-key JWT site of the project's own was read; it fails on what its libraries or runtime cannot do.");
  else if (!g.applicable) console.log("  No public-key JWT site of the project's own was read, so the stage conditions have nothing to check.");
  for (const v of g.violations) console.log(`  ${v.invariant} [${v.rule}] ${v.where}\n      ${v.message}`);
  if (g.external.length) {
    console.log(`  Waiting on another party (${g.external.length}), not held to this stage:`);
    for (const x of g.external) console.log(`    ${x.where}  ${x.role === 'sign' ? 'signed for' : 'issued by'} ${x.issuer}, ${Array.isArray(x.algorithms) ? x.algorithms.join('+') : x.algorithms}  [${x.basis}]`);
  }
  if (g.declared.length) {
    console.log(`  Judged on algorithms from the project file, not the code (${g.declared.length}):`);
    for (const d of g.declared) console.log(`    ${d.where}  ${d.api} ${d.algorithms.join(', ')}  [${d.reason}]`);
  }
  if (failing.length && !nothingToRead) {
    console.log(`  Not judged, failing the gate (${failing.length}): the project's own code that could not be read`);
    for (const u of failing) console.log(`    ${u.where}  ${u.reason}`);
    console.log('    Declare the algorithms in use under "sites" in pq-migration.json, or pass --allow-unjudged to let these through.');
  }
  const rest = g.unverified.filter((u) => !u.fails);
  if (rest.length) {
    console.log(`  Not judged (${rest.length})${strict ? ', counted as failures by --strict' : ''}:`);
    for (const u of rest) console.log(`    ${u.where}  ${u.reason}`);
  }
  if (allowUnjudged && count('unresolved') + unread.length + otherJwt.length + [...callsNotRead.keys()].filter(isOwn).length > 0) console.log("  --allow-unjudged: the project's own unreadable sites are not counted against the gate.");
  if (gateByPackage) {
    console.log(`  By package (${gateByPackage.length}):`);
    for (const p of gateByPackage) {
      const state = !p.passed ? 'FAIL' : p.applicable ? 'PASS' : 'NOT APPLICABLE';
      const detail = [p.violations ? `${p.violations} violation${p.violations > 1 ? 's' : ''}` : '', p.unverified ? `${p.unverified} not judged` : ''].filter(Boolean).join(', ');
      console.log(`    ${p.package}  ${state}${detail ? `  (${detail})` : ''}`);
    }
  }
  if (flag('--write-baseline')) console.log(g.passed ? `  Baseline written to ${flag('--write-baseline')}` : '  Baseline not written because the gate failed.');
}
if (gateResult && !gateResult.passed) process.exitCode = 1;
