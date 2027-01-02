// Import specifiers, and the project's own modules that hand a JWT library on:
// `export * from 'jose'`, `export { jwtVerify } from 'jose'`, `module.exports = require('jsonwebtoken')`.
// A file that imports such a module uses the library without naming it.
import ts from 'typescript';
import { libraryOf } from './capabilities.ts';

/**
 * The npm name behind a specifier that is written as an address: `npm:jose@5/jwt/verify`,
 * `jsr:@panva/jose@6`, `https://esm.sh/jose@5.2.0`, `https://deno.land/x/jose@v4.14.4/index.ts`.
 */
export function bareSpecifier(spec: string): string {
  const m =
    /^(?:npm:|jsr:)\/?((?:@[\w.-]+\/)?[\w.-]+)(?:@[^/]*)?(\/.*)?$/.exec(spec) ??
    /^https?:\/\/(?:esm\.sh|cdn\.skypack\.dev|unpkg\.com|jspm\.dev|esm\.run|cdn\.jsdelivr\.net\/npm)\/(?:v\d+\/|stable\/|pin\/)?((?:@[\w.-]+\/)?[\w.-]+)(?:@[^/?]*)?(\/[^?]*)?(?:\?.*)?$/.exec(spec) ??
    /^https?:\/\/deno\.land\/x\/([\w-]+)(?:@[^/]*)?(\/.*)?$/.exec(spec);
  if (!m) return spec;
  const name = m[1] === '@panva/jose' ? 'jose' : m[1] === '@hono/hono' ? 'hono' : m[1] === 'djwt' ? '@zaubrik/djwt' : m[1]!;
  // A path behind an address is a file of the package, except where the path says which part of it is used.
  return spec.startsWith('http') && name !== 'hono' ? name : name + (m[2] ?? '');
}

/** What a name stands for: a library's export, or the library itself ('default' or '*'). */
export interface Exported {
  library: string;
  imported: string;
}
export interface ModuleExports {
  /** Exported name -> what it is; '=' is `module.exports = ...` itself. */
  named: Map<string, Exported>;
  /** Libraries whose every export the module passes on. */
  stars: Set<string>;
}

/** What the project's own specifiers lead to, for one file. */
export interface Linker {
  /** A specifier as its npm name: addresses and `"tokens": "npm:jsonwebtoken@9"` aliases undone. */
  bare(spec: string): string;
  exportsOf(spec: string): ModuleExports | undefined;
}

const LIBRARY_NAMES = /['"`][^'"`\n]*(?:jose|jsonwebtoken|hono\/|@fastify\/jwt)[^'"`\n]*['"`]/;
const EXPORTS = /\bexport\b|\bexports\b/;

const stemOf = (p: string) => p.replace(/\.[cm]?[jt]sx?$/, '').replace(/(^|\/)index$/, '');
export const joinPath = (from: string, spec: string): string => {
  const parts: string[] = [];
  for (const seg of `${from.replace(/[^/]*$/, '')}${spec}`.split('/')) {
    if (seg === '..') parts.pop();
    else if (seg !== '.' && seg !== '') parts.push(seg);
  }
  return stemOf(parts.join('/'));
};

export class ProjectModules {
  private readonly byStem = new Map<string, ModuleExports>();
  private readonly fileOf = new Map<string, string>(); // stem -> file
  /** Files whose re-exports some other file was found to use. */
  readonly used = new Set<string>();
  private readonly aliases: ReadonlyMap<string, string>;
  private readonly packages: ReadonlyMap<string, string>;

  /**
   * @param files path -> text of the sources that are read
   * @param aliases package.json or deno.json names that stand for another package
   * @param packages the project's own package names -> their directories ('' for the root)
   */
  constructor(files: ReadonlyMap<string, string>, aliases: ReadonlyMap<string, string> = new Map(), packages: ReadonlyMap<string, string> = new Map()) {
    this.aliases = aliases;
    this.packages = packages;
    const names = aliases.size ? new RegExp(`['"\`](?:${[...aliases.keys()].map((a) => a.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')).join('|')})['"\`/]`) : undefined;
    let next = [...files].filter(([, text]) => EXPORTS.test(text) && (LIBRARY_NAMES.test(text) || names?.test(text))).map(([f]) => f);
    // Barrels: an index.ts that passes on what jwt.ts passes on, a few steps deep.
    for (let pass = 0; pass < 4 && next.length; pass++) {
      const before = this.byStem.size;
      for (const f of next) this.read(f, files.get(f)!);
      if (this.byStem.size === before) break;
      const last = this.segments();
      next = [...files].filter(([f, text]) => !this.byStem.has(stemOf(f)) && EXPORTS.test(text) && last.test(text)).map(([f]) => f);
    }
  }

  get size() {
    return this.byStem.size;
  }
  files(): string[] {
    return [...this.fileOf.values()];
  }
  /** Matches a text that may import one of these modules, by the last segment of its path. */
  segments(): RegExp {
    const last = new Set<string>();
    for (const [stem, file] of this.fileOf) {
      const name = stem.replace(/^.*\//, '');
      if (name) last.add(name);
      for (const [pkg, dir] of this.packages) if (dir === '' || file.startsWith(`${dir}/`)) last.add(pkg);
      if (/(^|\/)index\.\w+$/.test(file)) last.add('.');
    }
    const any = [...last].map((s) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')).join('|');
    return any ? new RegExp(`['"\`](?:[^'"\`\\n]{0,300}/)?(?:${any})(?:/index)?(?:\\.[cm]?[jt]sx?)?/?['"\`]`) : /(?!)/;
  }

  linker(from: string): Linker {
    return {
      bare: (spec) => this.bare(spec),
      exportsOf: (spec) => {
        const stem = this.find(from, spec);
        if (stem === undefined || stem === stemOf(from)) return undefined;
        this.used.add(this.fileOf.get(stem)!);
        return this.byStem.get(stem);
      },
    };
  }

  private bare(spec: string): string {
    const bare = bareSpecifier(spec);
    const own = this.aliases.get(bare);
    if (own) return own;
    for (const [alias, name] of this.aliases) if (bare.startsWith(`${alias}/`)) return name + bare.slice(alias.length);
    return bare;
  }

  private find(from: string, spec: string): string | undefined {
    if (spec.startsWith('.')) {
      const stem = joinPath(from, spec);
      return this.byStem.has(stem) ? stem : undefined;
    }
    for (const [name, dir] of this.packages) {
      if (spec !== name && !spec.startsWith(`${name}/`)) continue;
      const sub = stemOf(spec.slice(name.length + 1));
      const at = (p: string) => [dir, p].filter(Boolean).join('/');
      return [at(sub), at(`src${sub ? `/${sub}` : ''}`)].find((s) => this.byStem.has(s));
    }
    // `@/lib/jwt`, `~/lib/jwt`, `#lib/jwt`, `src/lib/jwt`, `@app/lib/jwt`: by the end of the path.
    const rest = /^(?:[@~]\/|#\/?|src\/|@[\w-]+\/)(.+)$/.exec(spec)?.[1];
    if (!rest) return undefined;
    const tail = stemOf(rest);
    const hits = [...this.byStem.keys()].filter((s) => s === tail || s.endsWith(`/${tail}`));
    return hits.length === 1 ? hits[0] : undefined;
  }

  private read(file: string, text: string): void {
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
    const out: ModuleExports = { named: new Map(), stars: new Set() };
    const local = new Map<string, Exported>();
    const whole = (spec: string, imported: string): Exported | undefined => {
      const library = libraryOf(this.bare(spec));
      if (library) return { library, imported };
      const ex = this.linker(file).exportsOf(spec);
      return ex && lookup(ex, imported);
    };
    const value = (e: ts.Expression): Exported | undefined => {
      if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e)) return value(e.expression);
      if (ts.isIdentifier(e)) return local.get(e.text);
      if (ts.isCallExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === 'require' && e.arguments[0] && ts.isStringLiteral(e.arguments[0])) {
        return whole(e.arguments[0].text, 'default') ?? whole(e.arguments[0].text, '=');
      }
      if (ts.isPropertyAccessExpression(e)) {
        const on = value(e.expression);
        return on && isModule(on) ? { library: on.library, imported: e.name.text } : undefined;
      }
      return undefined;
    };
    const set = (name: string, v: Exported | undefined) => {
      if (v) out.named.set(name, v);
    };
    const members = (e: ts.ObjectLiteralExpression) => {
      for (const p of e.properties) {
        if (ts.isShorthandPropertyAssignment(p)) set(p.name.text, local.get(p.name.text));
        else if (ts.isPropertyAssignment(p) && ts.isIdentifier(p.name)) set(p.name.text, value(p.initializer));
        else if (ts.isSpreadAssignment(p)) {
          const v = value(p.expression);
          if (v && isModule(v)) out.stars.add(v.library);
        }
      }
    };
    const exported = (n: ts.Statement) => ts.canHaveModifiers(n) && ts.getModifiers(n)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
    for (const st of sf.statements) {
      if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier) && st.importClause && !st.importClause.isTypeOnly) {
        const spec = st.moduleSpecifier.text;
        const c = st.importClause;
        const put = (name: string, v: Exported | undefined) => v && local.set(name, v);
        if (c.name) put(c.name.text, whole(spec, 'default'));
        if (c.namedBindings && ts.isNamespaceImport(c.namedBindings)) put(c.namedBindings.name.text, whole(spec, '*'));
        if (c.namedBindings && ts.isNamedImports(c.namedBindings)) {
          for (const e of c.namedBindings.elements) if (!e.isTypeOnly) put(e.name.text, whole(spec, (e.propertyName ?? e.name).text));
        }
      } else if (ts.isExportDeclaration(st) && !st.isTypeOnly) {
        const spec = st.moduleSpecifier && ts.isStringLiteral(st.moduleSpecifier) ? st.moduleSpecifier.text : undefined;
        if (!st.exportClause && spec) {
          const library = libraryOf(this.bare(spec));
          if (library) out.stars.add(library);
          const ex = library ? undefined : this.linker(file).exportsOf(spec);
          ex?.stars.forEach((s) => out.stars.add(s));
          ex?.named.forEach((v, k) => k !== 'default' && k !== '=' && out.named.set(k, v));
        } else if (st.exportClause && ts.isNamespaceExport(st.exportClause) && spec) {
          set(st.exportClause.name.text, whole(spec, '*'));
        } else if (st.exportClause && ts.isNamedExports(st.exportClause)) {
          for (const e of st.exportClause.elements) {
            if (e.isTypeOnly) continue;
            const from = (e.propertyName ?? e.name).text;
            set(e.name.text, spec ? whole(spec, from) : local.get(from));
          }
        }
      } else if (ts.isExportAssignment(st)) {
        set(st.isExportEquals ? '=' : 'default', value(st.expression));
      } else if (ts.isVariableStatement(st)) {
        for (const d of st.declarationList.declarations) {
          if (!d.initializer) continue;
          const v = value(d.initializer);
          if (!v) continue;
          const names: [string, Exported][] = ts.isIdentifier(d.name)
            ? [[d.name.text, v]]
            : ts.isObjectBindingPattern(d.name) && isModule(v)
              ? d.name.elements.flatMap((e) => (ts.isIdentifier(e.name) ? [[e.name.text, { library: v.library, imported: e.propertyName?.getText(sf) ?? e.name.text }] as [string, Exported]] : []))
              : [];
          for (const [name, x] of names) {
            local.set(name, x);
            if (exported(st)) set(name, x);
          }
        }
      } else if (ts.isExpressionStatement(st) && ts.isBinaryExpression(st.expression) && st.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const left = st.expression.left.getText(sf);
        const right = st.expression.right;
        if (left === 'module.exports') {
          if (ts.isObjectLiteralExpression(right)) members(right);
          else set('=', value(right));
        } else {
          const name = /^(?:module\.)?exports\.(\w+)$/.exec(left)?.[1];
          if (name) set(name, value(right));
        }
      }
    }
    if (out.named.size || out.stars.size) {
      this.byStem.set(stemOf(file), out);
      this.fileOf.set(stemOf(file), file);
    }
  }
}

const isModule = (x: Exported) => x.imported === 'default' || x.imported === '*';

/** The exports whose use decides what a token is signed or verified with. */
export const SIGNIFICANT: Record<string, RegExp> = {
  jsonwebtoken: /^(sign|verify)$/,
  jose: /^(jwtVerify|compactVerify|flattenedVerify|generalVerify|SignJWT|CompactSign|FlattenedSign|GeneralSign)$/,
  'hono/jwt': /^(sign|verify|jwt|verifyWithJwks)$/,
  'hono/jwk': /^jwk$/,
  '@fastify/jwt': /^(default|fastifyJwt)$/,
};

/** What a name imported from such a module stands for. */
export function lookup(ex: ModuleExports, name: string): Exported | undefined {
  const own = ex.named.get(name) ?? (name === 'default' ? ex.named.get('=') : undefined);
  if (own) return own;
  const whole = ex.named.get('=');
  if (whole && isModule(whole)) return { library: whole.library, imported: name };
  if (name === '*') return ex.stars.size === 1 && !ex.named.size ? { library: [...ex.stars][0]!, imported: '*' } : undefined;
  for (const library of ex.stars) if (SIGNIFICANT[library]?.test(name)) return { library, imported: name };
  return undefined;
}

/** Names of package.json dependencies and deno.json imports that stand for another package. */
export function aliasesIn(manifest: any): [string, string][] {
  const out: [string, string][] = [];
  const add = (name: string, target: unknown) => {
    if (typeof target !== 'string' || !/^(npm:|jsr:|https?:)/.test(target)) return;
    const bare = bareSpecifier(target.startsWith('npm:') ? target.replace(/^(npm:(?:@[^/]+\/)?[^@/]+)@.*$/, '$1') : target);
    if (bare !== name && /^(@[\w.-]+\/)?[\w.-]+$/.test(bare)) out.push([name.replace(/\/$/, ''), bare]);
  };
  for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies', 'imports']) {
    const map = manifest?.[field];
    if (map && typeof map === 'object') for (const [name, target] of Object.entries(map)) add(name, target);
  }
  return out;
}
