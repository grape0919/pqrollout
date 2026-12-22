// What a package depends on, read from a lockfile: npm (package-lock.json v2/v3,
// npm-shrinkwrap.json), pnpm (pnpm-lock.yaml v9), yarn v1 and yarn berry (yarn.lock).
// Used to find packages that sign or verify tokens with a JWT library underneath,
// whatever their own name, so that a package on no list is not missed.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/** name@version -> the versions its dependencies resolved to (name -> version). */
export interface DepGraph {
  versionsOf(name: string): string[];
  depsOf(name: string, version: string): Map<string, string> | undefined;
}

const key = (name: string, version: string) => `${name}@${version}`;

class Graph implements DepGraph {
  readonly nodes = new Map<string, Map<string, string>>();
  readonly versions = new Map<string, Set<string>>();
  add(name: string, version: string, deps: Map<string, string>) {
    const k = key(name, version);
    const had = this.nodes.get(k);
    if (had) for (const [d, v] of deps) had.set(d, v);
    else this.nodes.set(k, deps);
    this.versions.set(name, (this.versions.get(name) ?? new Set()).add(version));
  }
  versionsOf(name: string) {
    return [...(this.versions.get(name) ?? [])];
  }
  depsOf(name: string, version: string) {
    return this.nodes.get(key(name, version));
  }
}

/** The graph of a lockfile, by its file name; undefined if the format is not one of these. */
export function parseLockfile(fileName: string, text: string): DepGraph | undefined {
  const t = text.replaceAll('\r\n', '\n');
  if (/package-lock\.json$|npm-shrinkwrap\.json$/.test(fileName)) return fromNpm(t);
  if (/pnpm-lock\.yaml$/.test(fileName)) return fromPnpm(t);
  if (/yarn\.lock$/.test(fileName)) return t.includes('__metadata:') ? fromBerry(t) : fromYarnV1(t);
  return undefined;
}

function fromNpm(text: string): DepGraph | undefined {
  let lock: { packages?: Record<string, { version?: string; dependencies?: Record<string, string>; optionalDependencies?: Record<string, string>; link?: boolean }> };
  try {
    lock = JSON.parse(text);
  } catch {
    return undefined;
  }
  const pkgs = lock.packages;
  if (!pkgs) return undefined;
  const g = new Graph();
  const nameOf = (path: string) => path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length);
  // A dependency of the package at `path` is found the way Node.js finds it: in its own
  // node_modules, then in each one further up.
  const find = (path: string, dep: string): string | undefined => {
    let base = path;
    for (;;) {
      const hit = pkgs[`${base}/node_modules/${dep}`];
      if (hit?.version) return hit.version;
      const i = base.lastIndexOf('node_modules/');
      if (i < 0) break;
      base = base.slice(0, i).replace(/\/$/, '');
      if (!base) break;
    }
    return pkgs[`node_modules/${dep}`]?.version;
  };
  for (const [path, p] of Object.entries(pkgs)) {
    if (!path.includes('node_modules/') || !p.version || p.link) continue;
    const deps = new Map<string, string>();
    for (const d of Object.keys({ ...p.dependencies, ...p.optionalDependencies })) {
      const v = find(path, d);
      if (v) deps.set(d, v);
    }
    g.add(nameOf(path), p.version, deps);
  }
  return g;
}

const unquote = (s: string) => s.trim().replace(/^['"]|['"]$/g, '');
// "@scope/name@1.2.3(peer@1.0.0)" -> ["@scope/name", "1.2.3"]
const splitAt = (spec: string): [string, string] | undefined => {
  const s = unquote(spec).replace(/\(.*$/, '');
  const at = s.lastIndexOf('@');
  if (at <= 0) return undefined;
  return [s.slice(0, at), s.slice(at + 1)];
};

function fromPnpm(text: string): DepGraph {
  const g = new Graph();
  const lines = text.split('\n');
  // v9 keeps dependencies under `snapshots:`; older versions under `packages:` with a leading "/".
  let section = '';
  let current: [string, string] | undefined;
  let deps = new Map<string, string>();
  let inDeps = false;
  const flush = () => {
    if (current) g.add(current[0], current[1], deps);
    current = undefined;
    deps = new Map();
    inDeps = false;
  };
  for (const line of lines) {
    if (/^\S/.test(line)) {
      flush();
      section = line.replace(/:.*$/, '');
      continue;
    }
    if (section !== 'snapshots' && section !== 'packages') continue;
    const m2 = /^ {2}(\S.*):\s*$/.exec(line);
    if (m2) {
      flush();
      const spec = unquote(m2[1]!).replace(/^\//, '');
      current = splitAt(spec);
      continue;
    }
    if (!current) continue;
    const m4 = /^ {4}(\w+):\s*$/.exec(line);
    if (m4) {
      inDeps = m4[1] === 'dependencies' || m4[1] === 'optionalDependencies';
      continue;
    }
    const m6 = inDeps && line.length < MAX_DEP_LINE ? /^ {6}(\S+?):\s*(\S+)\s*$/.exec(line) : undefined;
    if (m6) {
      const v = unquote(m6[2]!).replace(/\(.*$/, '');
      if (!/^(link|file|workspace):/.test(v)) deps.set(unquote(m6[1]!), v);
    }
  }
  flush();
  return g;
}

/** A dependency is a name and a range. A longer line is not one, and would be slow to match. */
const MAX_DEP_LINE = 1000;

function fromYarnV1(text: string): DepGraph {
  // First pass: descriptor (name@range) -> version. Second: dependencies through descriptors.
  type Entry = { descriptors: string[]; version?: string; deps: [string, string][] };
  const entries: Entry[] = [];
  let e: Entry | undefined;
  let inDeps = false;
  for (const line of text.split('\n')) {
    if (/^\S/.test(line) && !line.startsWith('#')) {
      e = { descriptors: line.replace(/:\s*$/, '').split(/,\s*/).map(unquote), deps: [] };
      entries.push(e);
      inDeps = false;
      continue;
    }
    if (!e) continue;
    const v = /^ {2}version "?([^"\s]+)"?/.exec(line);
    if (v) e.version = v[1];
    if (/^ {2}\S/.test(line)) inDeps = /^ {2}(dependencies|optionalDependencies):/.test(line);
    const d = inDeps && line.length < MAX_DEP_LINE ? /^ {4}("?[^"\s]+"?)\s+"?([^"\s][^"]*?)"?\s*$/.exec(line) : undefined;
    if (d) e.deps.push([unquote(d[1]!), d[2]!]);
  }
  const byDescriptor = new Map<string, string>();
  for (const x of entries) if (x.version) for (const d of x.descriptors) byDescriptor.set(d, x.version);
  const g = new Graph();
  for (const x of entries) {
    if (!x.version) continue;
    const name = splitAt(x.descriptors[0]!)?.[0];
    if (!name) continue;
    const deps = new Map<string, string>();
    for (const [n, range] of x.deps) {
      const v = byDescriptor.get(`${n}@${range}`);
      if (v) deps.set(n, v);
    }
    g.add(name, x.version, deps);
  }
  return g;
}

function fromBerry(text: string): DepGraph {
  type Entry = { descriptors: string[]; version?: string; deps: [string, string][] };
  const entries: Entry[] = [];
  let e: Entry | undefined;
  let inDeps = false;
  for (const line of text.split('\n')) {
    if (/^"?[^\s#]/.test(line) && line.endsWith(':')) {
      e = { descriptors: unquote(line.slice(0, -1)).split(/,\s*/).map(unquote), deps: [] };
      entries.push(e);
      inDeps = false;
      continue;
    }
    if (!e) continue;
    const v = /^ {2}version:\s*"?([^"\s]+)"?/.exec(line);
    if (v) e.version = v[1];
    if (/^ {2}\S/.test(line)) inDeps = /^ {2}(dependencies|optionalDependencies):/.test(line);
    const d = inDeps && line.length < MAX_DEP_LINE ? /^ {4}("?[^"\s:]+"?(?:\/[^"\s:]+"?)?):\s*"?([^"\s][^"]*?)"?\s*$/.exec(line) : undefined;
    if (d) e.deps.push([unquote(d[1]!), d[2]!]);
  }
  const byDescriptor = new Map<string, string>();
  for (const x of entries) if (x.version) for (const d of x.descriptors) byDescriptor.set(d, x.version);
  const g = new Graph();
  for (const x of entries) {
    if (!x.version || x.descriptors.some((d) => /@workspace:/.test(d))) continue;
    const first = x.descriptors[0]!;
    const at = first.indexOf('@', 1);
    if (at <= 0) continue;
    const name = first.slice(0, at);
    const deps = new Map<string, string>();
    for (const [n, range] of x.deps) {
      const r = /^[a-z]+:/.test(range) ? range : `npm:${range}`;
      const v = byDescriptor.get(`${n}@${r}`);
      if (v) deps.set(n, v);
    }
    g.add(name, x.version, deps);
  }
  return g;
}

/** Libraries that sign or verify JWTs (or JWS) themselves. */
export const JWT_PRIMITIVES = new Set(['jose', 'jsonwebtoken', 'jws', 'node-jose', 'jsrsasign', 'fast-jwt', 'jwt-simple', 'njwt', 'oauth4webapi']);

export interface Underneath {
  /** The JWT library found, with its version. */
  library: string;
  version: string;
  /** The packages leading to it, starting with the one imported. */
  path: string[];
}

/**
 * The JWT libraries a package reaches through its dependencies, nearest first, at most
 * `depth` steps away. Each library is given once, by its shortest path.
 */
export function jwtUnderneath(graph: DepGraph, name: string, version: string, depth = 4): Underneath[] {
  const found = new Map<string, Underneath>();
  const seen = new Set<string>([key(name, version)]);
  let frontier: { name: string; version: string; path: string[] }[] = [{ name, version, path: [`${name}@${version}`] }];
  for (let step = 0; step < depth && frontier.length; step++) {
    const next: typeof frontier = [];
    for (const n of frontier) {
      for (const [d, v] of graph.depsOf(n.name, n.version) ?? []) {
        const k = key(d, v);
        if (seen.has(k)) continue;
        seen.add(k);
        if (JWT_PRIMITIVES.has(d)) {
          if (!found.has(d)) found.set(d, { library: d, version: v, path: n.path });
          continue;
        }
        next.push({ name: d, version: v, path: [...n.path, `${d}@${v}`] });
      }
    }
    frontier = next;
  }
  return [...found.values()];
}

const LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock'];
const graphs = new Map<string, DepGraph | undefined>();

/**
 * The dependency graph of the lockfile that governs a package: the nearest one at or above
 * it, up to the checked directory, then the workspace's lockfile above that if there is one.
 */
export function lockGraphFor(root: string, pkgDir: string, workspaceDir?: string): DepGraph | undefined {
  const dirs: string[] = [];
  for (let d = pkgDir; ; d = d.includes('/') ? d.slice(0, d.lastIndexOf('/')) : '') {
    dirs.push(join(root, d));
    if (!d) break;
  }
  if (workspaceDir) dirs.push(workspaceDir);
  for (const dir of dirs) {
    for (const name of LOCKFILES) {
      const file = join(dir, name);
      if (!existsSync(file)) continue;
      if (!graphs.has(file)) {
        let text: string | undefined;
        try {
          text = readFileSync(file, 'utf8');
        } catch {
          text = undefined;
        }
        graphs.set(file, text === undefined ? undefined : parseLockfile(name, text));
      }
      const g = graphs.get(file);
      if (g) return g;
    }
  }
  return undefined;
}

/** Bare package names imported or required by a source text (not relative, not node:). */
export function importedPackages(text: string): Set<string> {
  const out = new Set<string>();
  for (const m of text.matchAll(/(?:^|[^.\w$])(?:import\s[^'"]{0,5000}?from\s*|import\s*\(\s*|require\s*\(\s*|import\s+|export\s[^'"]{0,5000}?from\s*)['"]([^'"./#~][^'"]*)['"]/g)) {
    const s = m[1]!;
    if (s.startsWith('node:') || s.startsWith('@/') || /^[a-z]+:/.test(s)) continue;
    const name = s.startsWith('@') ? s.split('/').slice(0, 2).join('/') : s.split('/')[0]!;
    if (/^@?[a-z0-9][\w.-]*(\/[a-z0-9][\w.-]*)?$/i.test(name)) out.add(name);
  }
  return out;
}
