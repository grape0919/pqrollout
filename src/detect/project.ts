// Project-level facts: source files, library versions, Node.js runtime.
import { closeSync, existsSync, openSync, readFileSync, readSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { JWT_LIBRARIES } from './capabilities.ts';

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'coverage', '.next', 'out', 'vendor', '.turbo', '.cache',
]);
/** Svelte, Vue and Astro files: the code in them, with every other character blanked so that lines keep their numbers. */
export function scriptOf(file: string, text: string): string {
  const blank = (s: string) => s.replace(/[^\r\n]/g, ' ');
  let out = '';
  let at = 0;
  const keep = (from: number, to: number) => {
    out += blank(text.slice(at, from)) + text.slice(from, to);
    at = to;
  };
  if (file.endsWith('.astro')) {
    const open = /^\s*---\r?\n/.exec(text);
    const close = open ? text.indexOf('\n---', open[0].length - 1) : -1;
    if (open && close > 0) keep(open[0].length, close + 1);
  }
  // indexOf, not one pattern over the file: an unclosed tag repeated many times would take quadratic time.
  const lower = text.toLowerCase();
  for (let i = lower.indexOf('<script', at); i >= 0; i = lower.indexOf('<script', at)) {
    const from = lower.indexOf('>', i) + 1;
    const to = from ? lower.indexOf('</script', from) : -1;
    if (to < 0) break;
    keep(from, to);
  }
  return out + blank(text.slice(at));
}

/** A command without an extension, `bin/verify`, that starts with `#!/usr/bin/env node`. */
const isNodeScript = (file: string): boolean => {
  const fd = openSync(file, 'r');
  try {
    const head = Buffer.alloc(80);
    return /^#![^\n]*\b(node|bun|deno|tsx|ts-node)\b/.test(head.toString('latin1', 0, readSync(fd, head, 0, 80, 0)));
  } finally {
    closeSync(fd);
  }
};
const SOURCE_EXT = /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/;

export interface Walked {
  sources: string[];
  packageJsons: string[];
  dockerfiles: string[];
  /** Manifests of other languages: the code is not read, but a JWT library among the dependencies can be named. */
  otherManifests: string[];
  /** Svelte, Vue, Astro and MDX files: their scripts are read (not those of MDX), and what they import is counted. */
  components: string[];
  /** Source files over MAX_SOURCE_BYTES, which are not read. */
  tooLarge: string[];
}

export const MAX_SOURCE_BYTES = 1_000_000;

const OTHER_MANIFEST = /^(Cargo\.toml|go\.mod|pyproject\.toml|Pipfile|requirements[\w.-]*\.txt|pom\.xml|build\.gradle(\.kts)?)$/;
export type OtherLanguage = 'Rust' | 'Go' | 'Python' | 'Java or Kotlin';

const RUST_JWT = /^(jsonwebtoken|josekit|jwt-simple|jwt-compact|biscuit|frank_jwt|jwt|jws|jose-jwt)$/;
const GO_JWT = /^\s*(?:require\s+)?((?:github\.com\/(?:golang-jwt\/jwt|dgrijalva\/jwt-go|lestrrat-go\/jwx|go-jose\/go-jose|coreos\/go-oidc|MicahParks\/keyfunc|cristalhq\/jwt)|gopkg\.in\/(?:square|go-jose)\/go-jose)[\w./-]*)\s+v[^\n]*$/;
const PYTHON_JWT = /^(pyjwt|python-jose|jwcrypto|authlib|joserfc|josepy|djangorestframework-simplejwt|flask-jwt-extended|python-jwt)$/;
const JAVA_JWT = /\b(io\.jsonwebtoken|java-jwt|nimbus-jose-jwt|jose4j|spring-security-oauth2-jose|spring-security-oauth2-resource-server|spring-boot-starter-oauth2-resource-server|quarkus-smallrye-jwt|smallrye-jwt)\b/g;

/** JWT libraries that a manifest of another language asks for. Only the manifest is read, not the code. */
export function jwtLibrariesIn(file: string, text: string): { language: OtherLanguage; libraries: string[] } {
  const found = new Set<string>();
  const lines = text.split(/\r?\n/);
  const name = file.replace(/^.*\//, '');
  if (name === 'Cargo.toml') {
    let section = '';
    for (const line of lines) {
      const header = /^\s*\[([^\]]+)\]/.exec(line);
      if (header) {
        section = header[1]!.trim();
        // [dependencies.jsonwebtoken]
        const table = /^(?:target\..+\.)?(?:build-)?dependencies\.([\w-]+)$/.exec(section);
        if (table && RUST_JWT.test(table[1]!) && !section.includes('build-')) found.add(table[1]!);
        continue;
      }
      // Dependencies of this crate, not those of the workspace table or of tests and build scripts.
      if (!/^(?:target\..+\.)?dependencies$/.test(section)) continue;
      const dep = /^\s*([\w-]+)\s*=/.exec(line);
      if (dep && RUST_JWT.test(dep[1]!)) found.add(dep[1]!);
    }
    return { language: 'Rust', libraries: [...found].sort() };
  }
  if (name === 'go.mod') {
    for (const line of lines) {
      const m = line.length < 500 && !line.includes('// indirect') ? GO_JWT.exec(line) : null;
      if (m) found.add(m[1]!);
    }
    return { language: 'Go', libraries: [...found].sort() };
  }
  if (name === 'pom.xml' || name.startsWith('build.gradle')) {
    for (const m of text.matchAll(JAVA_JWT)) found.add(m[1]!);
    return { language: 'Java or Kotlin', libraries: [...found].sort() };
  }
  // Python: `PyJWT[crypto]==2.15.1` on a line of its own, quoted in a list, or `pyjwt = "^2"`.
  if (!/^requirements.*(dev|test|lint|docs)/i.test(name)) {
    for (const line of lines) {
      const m = /^\s*["']?([A-Za-z][\w.-]{0,60})(?:\[[\w, -]{0,60}\])?["']?\s*(?:$|[=<>~!;@,#"'])/.exec(line.slice(0, 200));
      const lib = m?.[1]!.toLowerCase().replaceAll('_', '-');
      if (lib && PYTHON_JWT.test(lib)) found.add(m![1]!);
      // dependencies = ["fastapi", "pyjwt>=2"] on one line
      if (name === 'pyproject.toml' && /^\s*[\w-]+\s*=\s*\[/.test(line)) {
        for (const q of line.slice(0, 5000).matchAll(/["']([A-Za-z][\w.-]{0,60})/g)) if (PYTHON_JWT.test(q[1]!.toLowerCase().replaceAll('_', '-'))) found.add(q[1]!);
      }
    }
  }
  return { language: 'Python', libraries: [...found].sort() };
}

export function walk(root: string): Walked {
  const out: Walked = { sources: [], packageJsons: [], dockerfiles: [], otherManifests: [], components: [], tooLarge: [] };
  const visit = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) visit(full);
      } else if (entry.name === 'package.json') {
        out.packageJsons.push(full);
      } else if (OTHER_MANIFEST.test(entry.name)) {
        out.otherManifests.push(full);
      } else if (/^Dockerfile/i.test(entry.name) || /\.dockerfile$/i.test(entry.name)) {
        out.dockerfiles.push(full);
      } else if (SOURCE_EXT.test(entry.name) && !entry.name.endsWith('.d.ts')) {
        (statSync(full).size < MAX_SOURCE_BYTES ? out.sources : out.tooLarge).push(full);
      } else if (/\.(svelte|vue|astro|mdx)$/.test(entry.name)) {
        if (statSync(full).size < MAX_SOURCE_BYTES) out.components.push(full);
      } else if (!entry.name.includes('.') && entry.isFile() && statSync(full).size < MAX_SOURCE_BYTES && isNodeScript(full)) {
        out.sources.push(full);
      }
    }
  };
  visit(root);
  return out;
}

// Test code and test infrastructure (e2e servers, mocks, fixtures) are left out
// by default: they say nothing about what runs in production.
export const isTestFile = (path: string) =>
  /(^|[\\/])(__tests__|__mocks__|spec|([^\\/]*[-_.])?(tests?|testing|e2e|playwright|cypress|mocks?|fixtures?)([-_.][^\\/]*)?)[\\/]|\.([a-z0-9]+-)?(test|spec|e2e)\.[cm]?[jt]sx?$|(^|[\\/._-])[Tt]est[-_]?([Uu]tils?|[Hh]elpers?)\.[cm]?[jt]sx?$/.test(path);

const readJson = (file: string): any => {
  try {
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return undefined;
  }
};
const readText = (file: string): string | undefined => {
  try {
    return readFileSync(file, 'utf8');
  } catch {
    return undefined;
  }
};

export interface LibraryVersion {
  name: string;
  version: string;
  /** Where the version came from. A declared range is weaker evidence than a lockfile. */
  source: 'lockfile' | 'installed' | 'declared range';
  major: number;
  /** Packages (directories relative to the root, '.' for the root) this version was resolved for. */
  packages: string[];
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
const DEP_FIELDS = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'];

/** The npm package a listed library is part of: 'hono/jwt' comes with hono. */
export const packageOfLibrary = (library: string) => library.split('/').slice(0, library.startsWith('@') ? 2 : 1).join('/');

/** JWT libraries declared in each package.json, keyed by package directory relative to the root ('' for the root). */
export function declaredLibraries(root: string, packageJsons: string[]): Map<string, Map<string, string>> {
  const out = new Map<string, Map<string, string>>();
  for (const file of packageJsons) {
    const pkg = readJson(file);
    const dir = relative(root, file).replaceAll('\\', '/').replace(/\/?package\.json$/, '');
    const libs = new Map<string, string>();
    for (const field of DEP_FIELDS) {
      for (const [name, range] of Object.entries<string>(pkg?.[field] ?? {})) {
        for (const lib of JWT_LIBRARIES) if (packageOfLibrary(lib) === name && !libs.has(lib)) libs.set(lib, String(range));
      }
    }
    out.set(dir, libs);
  }
  return out;
}

/** A directory and its ancestors up to the root, nearest first: 'a/b' gives ['a/b', 'a', '']. */
const upwards = (dir: string): string[] => {
  const out: string[] = [];
  let d = dir;
  for (;;) {
    out.push(d);
    if (d === '') return out;
    d = d.includes('/') ? d.slice(0, d.lastIndexOf('/')) : '';
  }
};

const distinctOnly = (versions: string[]): string | undefined => {
  const set = new Set(versions);
  return set.size === 1 ? [...set][0] : undefined;
};

function fromYarnLock(text: string, name: string, range: string | undefined): string | undefined {
  // An entry is a line of comma-separated "name@range" keys followed by its version.
  const entries = [...text.matchAll(/^("?[^\s#][^\n]*):\n\s+version:? "?([0-9][^"\n]*)/gm)]
    .map((m) => ({ keys: m[1]!.split(',').map((k) => k.trim().replace(/^"|"$/g, '')), version: m[2]! }))
    .filter((e) => e.keys.some((k) => k.startsWith(`${name}@`)));
  if (range) {
    const exact = entries.find((e) => e.keys.includes(`${name}@${range}`) || e.keys.includes(`${name}@npm:${range}`));
    if (exact) return exact.version;
  }
  return distinctOnly(entries.map((e) => e.version));
}

function fromPnpmLock(text: string, name: string, importer: string): string | undefined {
  // importers:\n  <dir>:\n    dependencies:\n      <name>:\n        specifier: ..\n        version: 1.2.3(peer..)
  const block = new RegExp(`^  '?${escapeRe(importer || '.')}'?:\\n((?:    [^\\n]*\\n|\\n)*)`, 'm').exec(text)?.[1];
  const own = block && new RegExp(`^      '?${escapeRe(name)}'?:\\n\\s+specifier:[^\\n]*\\n\\s+version: '?(\\d+\\.\\d+\\.\\d+[^\\s('"]*)`, 'm').exec(block)?.[1];
  if (own) return own;
  // Not a scoped namesake: "@types/jsonwebtoken@9.0.10" is not jsonwebtoken 9.0.10.
  const all = [...text.matchAll(new RegExp(`(?:^|[\\s'"]|\\/(?<!@[\\w.-]+\\/))${escapeRe(name)}@(\\d+\\.\\d+\\.\\d+[^\\s:'"()]*)`, 'gm'))].map((m) => m[1]!);
  return distinctOnly(all);
}

// Lockfiles are read once: every library of every package asks for them.
const lockCache = new Map<string, unknown>();
const cached = <T>(file: string, read: (f: string) => T): T => {
  if (!lockCache.has(file)) lockCache.set(file, read(file));
  return lockCache.get(file) as T;
};
const readLockText = (file: string) => cached(file, (f) => readText(f)?.replaceAll('\r\n', '\n'));

/** What the lockfiles in one directory say about a library, for the package at `inner` below it. */
function fromLocks(abs: string, inner: string, name: string, range: string | undefined): string | undefined {
  let version: string | undefined;
  const npmLock = cached(join(abs, 'package-lock.json'), readJson);
  if (npmLock?.packages) {
    // Workspaces nest a differing version under the package; otherwise it is hoisted.
    for (const d of upwards(inner)) {
      version = npmLock.packages[`${d ? `${d}/` : ''}node_modules/${name}`]?.version;
      if (version) break;
    }
  }
  const yarnLock = !version && readLockText(join(abs, 'yarn.lock'));
  if (yarnLock) version = fromYarnLock(yarnLock, name, range);
  const pnpmLock = !version && readLockText(join(abs, 'pnpm-lock.yaml'));
  if (pnpmLock) version = fromPnpmLock(pnpmLock, name, inner);
  return version;
}

/** 'packages/*' and 'apps/**' as used in a package.json "workspaces" list. */
const globToRegExp = (glob: string) => {
  const body = glob
    .replace(/^\.\//, '')
    .replace(/\/+$/, '')
    .split('**')
    .map((part) => part.split('*').map(escapeRe).join('[^/]*'))
    .join('.*');
  return new RegExp('^' + body + '$');
};

/**
 * The workspace a checked directory belongs to, when it is checked on its own:
 * the nearest directory above it that has a lockfile, provided that lockfile
 * (or the package.json beside it) lists the checked directory as a member.
 * A lockfile further up that does not list it belongs to some other project
 * and is not used.
 */
export function workspaceAbove(root: string): { dir: string; rel: string } | undefined {
  return cached(`workspace-above:${root}`, () => {
    let dir = root;
    for (let depth = 0; depth < 8; depth++) {
      const parent = dirname(dir);
      if (parent === dir) return undefined;
      dir = parent;
      const rel = relative(dir, root).replaceAll('\\', '/');
      const npmLock = cached(join(dir, 'package-lock.json'), readJson);
      const yarnLock = readLockText(join(dir, 'yarn.lock'));
      const pnpmLock = readLockText(join(dir, 'pnpm-lock.yaml'));
      if (!npmLock && yarnLock === undefined && pnpmLock === undefined) continue;
      const ws = readJson(join(dir, 'package.json'))?.workspaces;
      const patterns: unknown[] = Array.isArray(ws) ? ws : Array.isArray(ws?.packages) ? ws.packages : [];
      const member =
        npmLock?.packages?.[rel] !== undefined ||
        (pnpmLock !== undefined && new RegExp('^  \'?' + escapeRe(rel) + '\'?:', 'm').test(pnpmLock)) ||
        (yarnLock !== undefined && (yarnLock.includes('@workspace:' + rel + '"') || patterns.some((g) => globToRegExp(String(g)).test(rel))));
      return member ? { dir, rel } : undefined;
    }
    return undefined;
  });
}

/**
 * The version of one library as one package sees it. A repository can hold
 * several packages with different versions of the same library, so this is
 * resolved from the package outwards: its own package.json, lockfile and
 * node_modules first, then each parent directory up to the root.
 */
export function resolveVersion(
  root: string,
  declared: Map<string, Map<string, string>>,
  pkgDir: string,
  name: string,
): Omit<LibraryVersion, 'packages'> | undefined {
  const chain = upwards(pkgDir);
  const pkgName = packageOfLibrary(name);
  const range = chain.map((d) => declared.get(d)?.get(name)).find((r) => r !== undefined);
  let version: string | undefined;
  let source: LibraryVersion['source'] = 'lockfile';

  for (const lockDir of chain) {
    const inner = lockDir === '' ? pkgDir : pkgDir.slice(lockDir.length + 1); // package path relative to the lockfile
    version = fromLocks(join(root, lockDir), inner, pkgName, range);
    if (version) break;
  }
  // Checked on its own, a workspace member has no lockfile: the one above it applies.
  const above = workspaceAbove(root);
  if (!version && above) version = fromLocks(above.dir, pkgDir ? `${above.rel}/${pkgDir}` : above.rel, pkgName, range);
  if (!version) {
    for (const dir of [...chain.map((d) => join(root, d)), ...(above ? [above.dir] : [])]) {
      version = readJson(join(dir, 'node_modules', pkgName, 'package.json'))?.version;
      if (version) {
        source = 'installed';
        break;
      }
    }
  }
  if (!version) {
    if (range === undefined) return undefined;
    // A git, URL, file or workspace reference names no version: digits in it are a commit hash or a path.
    if (/^(github:|gitlab:|bitbucket:|git[+:]|https?:|file:|link:|workspace:|portal:|catalog:)|^[\w.-]+\/[\w.-]+(#.*)?$/.test(range)) return undefined;
    version = /\d+(\.\d+){0,2}/.exec(range)?.[0] ?? range;
    source = 'declared range';
  }
  return { name, version, source, major: Number.parseInt(version, 10) || 0 };
}

export interface RuntimeHint {
  /** A pin names the version that runs; a range only says what is allowed. */
  kind: 'pin' | 'range';
  source: string;
  raw: string;
  major?: number;
  minor?: number;
  /** Directory of the file that says so, relative to the root ('' for the root, '..' for the workspace above). */
  dir: string;
}

export function nodeRuntime(root: string, w: Walked): RuntimeHint[] {
  const hints: RuntimeHint[] = [];
  const add = (dir: string, source: string, raw: string | undefined, kind: RuntimeHint['kind'] = 'pin') => {
    if (!raw) return;
    const m = /(\d+)(?:\.(\d+))?/.exec(raw);
    hints.push({
      kind,
      source,
      raw: raw.trim(),
      major: m ? Number(m[1]) : undefined,
      minor: m?.[2] ? Number(m[2]) : undefined,
      dir,
    });
  };
  const versionFiles = (abs: string, dir: string, label: (name: string) => string) => {
    for (const name of ['.nvmrc', '.node-version']) {
      if (existsSync(join(abs, name))) add(dir, label(name), readText(join(abs, name)));
    }
    const toolVersions = readText(join(abs, '.tool-versions'));
    add(dir, label('.tool-versions'), toolVersions && /^nodejs\s+(\S+)/m.exec(toolVersions)?.[1]);
  };
  // A workspace member checked on its own runs on what the workspace root pins.
  const above = workspaceAbove(root);
  if (above) versionFiles(above.dir, '..', (name) => `${name} (workspace root)`);
  const packageDirs = w.packageJsons.map((f) => relative(root, dirname(f)).replaceAll('\\', '/'));
  for (const dir of new Set(['', ...packageDirs])) {
    versionFiles(join(root, dir), dir, (name) => (dir ? `${dir}/${name}` : name));
  }
  for (const file of w.packageJsons) {
    const pkg = readJson(file);
    const rel = relative(root, file).replaceAll('\\', '/');
    const dir = rel.replace(/\/?package\.json$/, '');
    add(dir, `${rel} engines.node`, pkg?.engines?.node, 'range');
    add(dir, `${rel} volta.node`, pkg?.volta?.node);
  }
  for (const file of w.dockerfiles) {
    const text = readText(file) ?? '';
    const rel = relative(root, file).replaceAll('\\', '/');
    // ARG NODE_VERSION=26.13.1 ... FROM node:${NODE_VERSION}-alpine
    // An image built on node that never runs Node.js code (a database image that only uses the
    // base layer) does not run the services' JWT code: its pin is not theirs.
    const body = text.replace(/^[ \t]*FROM\s.*$/gim, '').replace(/^[ \t]*#.*$/gm, '');
    // Installing a global tool (`npm install -g pm2`) is not running the project's code.
    const projectWork = /package\S*\.json|yarn\.lock|pnpm-lock|\.[cm]?[jt]sx?\b|\bnpm\s+(ci|run|start|install(?!\s+(-g|--global)\b))|\b(yarn|pnpm|npx)\b|\bnode\s+[^\s-]|"node"/i;
    if (!projectWork.test(body)) continue;
    const args = new Map([...text.matchAll(/^ARG\s+(\w+)=["']?([^\s"']+)/gim)].map((m) => [m[1]!, m[2]!]));
    for (const m of text.matchAll(/^FROM\s+(?:--\S+\s+)*(?:\S+\/)?node:(\S+)/gim)) {
      const tag = m[1]!.replace(/\$\{(\w+)(?::-([^}]{0,200}))?\}|\$(\w+)/g, (whole, a, fallback, b) => args.get(a ?? b) ?? fallback ?? whole);
      add(rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '', rel, tag);
    }
  }
  return hints;
}

/**
 * The packages (of those given) a pin applies to. A pin at or above a package
 * applies to it, and so does one inside it. A pin inside another package is
 * that package's own business, unless that package holds no source files: a
 * directory of Dockerfiles builds the services beside it, so it applies to all.
 */
export function pinApplies(pin: RuntimeHint, packages: string[], allPackageDirs: string[], dirsWithSources: Set<string>): string[] {
  const under = (dir: string, base: string) => base === '' || dir === base || dir.startsWith(`${base}/`);
  if (pin.dir === '..') return packages;
  // The package the pin's file belongs to: the deepest package directory at or above it.
  const owner = allPackageDirs.filter((d) => under(pin.dir, d)).sort((a, b) => b.length - a.length)[0] ?? '';
  // Examples, contributed setups, documentation, CI and test images are not what runs a
  // service: such a pin counts only for a package that lives in that directory itself.
  if (ASIDE_DIR.test(pin.dir)) return packages.filter((p) => under(p, pin.dir));
  return packages.filter((p) => under(p, pin.dir) || under(pin.dir, p) || owner === '' || !dirsWithSources.has(owner));
}
const ASIDE_DIR = /(^|\/)([\w.-]*[-_.])?mocks?(\/|$)|(^|\/)(contrib|examples?|samples?|demos?|docs?|documentation|tests?|testing|e2e|\.github|\.devcontainer)(\/|$)/;

/** ML-DSA arrived in node:crypto in Node 24.7. */
export function runtimeHasMlDsa(h: RuntimeHint): boolean | undefined {
  if (h.major === undefined) return undefined;
  if (h.major > 24) return true;
  if (h.major < 24) return false;
  // "24" alone (a Docker tag or range) resolves to the latest 24.x.
  return h.minor === undefined ? true : h.minor >= 7;
}
