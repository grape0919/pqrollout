// Finds JWT sign/verify call sites in one source file and works out, where it
// can be read off the code, which algorithms and what kind of key they use.
// Syntax-only: no type checker, no cross-file resolution.
import ts from 'typescript';
import { libraryOf } from './capabilities.ts';
import { SIGNIFICANT, bareSpecifier, lookup, type Linker, type ModuleExports } from './modules.ts';

export type Algorithms =
  /** `declared`: the reason given in the project file, when the values come from there and not from the code. */
  | { kind: 'literal'; values: string[]; declared?: string }
  | { kind: 'absent' }
  | { kind: 'inherited'; from: string }
  | { kind: 'unresolved'; why: string; source?: AlgorithmSource }
  | { kind: 'not-applicable' };

/**
 * Where an algorithm that is not written in the code comes from, when that much can be told:
 * the key in use (`key.alg`), configuration, an argument of the enclosing function, or a field.
 */
export type AlgorithmSource = 'key' | 'configuration' | 'caller' | 'field';

export type KeyKind = 'jwks' | 'secret' | 'public-key' | 'unknown';

export interface Site {
  file: string;
  line: number;
  library: string;
  /**
   * 'issue' is an issuer's list of algorithms it is allowed to sign with (an
   * OIDC server's enabled set). Having an algorithm there is not signing with it.
   */
  role: 'verify' | 'sign' | 'config' | 'issue';
  api: string;
  algorithms: Algorithms;
  key: KeyKind;
  /** Source text of the issuer the call names (literal or expression), if any. */
  issuer?: string;
  /** URLs written inside the call (a JWKS address, an issuer). */
  urls?: string[];
  /** Every distinct URL host literal in the file; a weaker hint. */
  fileUrls?: string[];
}

const SPREAD: Algorithms = { kind: 'unresolved', why: 'the arguments are spread from a list' };

/** Starts the `api` of a call on the request, the reply or the app, which may belong to another library. */
export const FASTIFY_CALL = '@fastify/jwt call';

export interface CookieUse {
  file: string;
  line: number;
  action: 'set' | 'read';
  name: string;
  text: string;
}

/**
 * A signing or verifying function of a JWT library that the file refers to without calling it
 * where it can be read: passed to another function, handed out in an object, stored. The calls
 * made through it are not read, so the report has a blind spot here.
 */
export interface UnreadUse {
  file: string;
  line: number;
  library: string;
  /** The library export, e.g. "verify", "SignJWT"; "*" for the module object itself. */
  fn: string;
  how: 'handed-out' | 'passed' | 'stored' | 'other';
  text: string;
}

export interface FileAnalysis {
  libraries: Set<string>;
  /** Libraries imported for a value, not only for types: `import type { JWK } from 'jose'` is not a use. */
  valueImports: Set<string>;
  /** Packages on no list whose name says that they handle JWTs. */
  unlisted: Set<string>;
  sites: Site[];
  cookies: CookieUse[];
  unread: UnreadUse[];
}

interface Binding {
  library: string;
  /** 'default', '*', or the exported name. */
  imported: string;
}

// oidc-provider 9.16.1, lib/helpers/defaults.js. The default signing algorithm is RS256.
const OIDC_PROVIDER_DEFAULT_ID_TOKEN_ALGS = ['RS256', 'PS256', 'ES256', 'Ed25519', 'EdDSA'];

const TOKEN_NAME = /jwt|token|id_?token|access|auth|session|bearer/i;
const NOT_TOKEN = /csrf|xsrf|locale|lang|theme|consent/i;

/**
 * @param globals exported string/array constants found anywhere in the project,
 *   by name, used when an algorithm list refers to a constant from another file.
 */
/** Adds to a list in a map. Pushes, never copies: a file can hold the same name a hundred thousand times. */
export function append<K, T>(map: Map<K, T[]>, key: K, value: T): void {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}

/**
 * Names under which a project hands out jsonwebtoken's own `sign` / `verify`, e.g.
 *   const jwt = () => ({ sign: jwtDep.sign, verify: jwtDep.verify })
 * gives "jwt". Calls such as `crypto.jwt().verify(...)` in other files, which import no JWT
 * library themselves, are then read as calls of the library.
 */
export function forwardersIn(file: string, text: string): Map<string, string> {
  const out = new Map<string, string>();
  if (!/jsonwebtoken/.test(text)) return out;
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  const whole = new Set<string>(); // default / namespace import, or require
  const named = new Set<string>(); // import { sign, verify }
  const visit = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === 'jsonwebtoken') {
      const c = node.importClause;
      if (c?.name) whole.add(c.name.text);
      if (c?.namedBindings && ts.isNamespaceImport(c.namedBindings)) whole.add(c.namedBindings.name.text);
      if (c?.namedBindings && ts.isNamedImports(c.namedBindings)) {
        for (const el of c.namedBindings.elements) if (/^(sign|verify)$/.test((el.propertyName ?? el.name).text)) named.add(el.name.text);
      }
    }
    if (
      ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isCallExpression(node.initializer) &&
      ts.isIdentifier(node.initializer.expression) && node.initializer.expression.text === 'require' &&
      node.initializer.arguments[0] && ts.isStringLiteral(node.initializer.arguments[0]) && node.initializer.arguments[0].text === 'jsonwebtoken'
    ) {
      whole.add(node.name.text);
    }
    if (ts.isObjectLiteralExpression(node)) {
      const forwards = node.properties.some((p) => {
        if (ts.isShorthandPropertyAssignment(p)) return named.has(p.name.text);
        if (!ts.isPropertyAssignment(p) || !ts.isIdentifier(p.name) || !/^(sign|verify)$/.test(p.name.text)) return false;
        const v = p.initializer;
        if (ts.isIdentifier(v)) return named.has(v.text);
        return ts.isPropertyAccessExpression(v) && ts.isIdentifier(v.expression) && whole.has(v.expression.text) && v.name.text === p.name.text;
      });
      if (forwards) {
        // The name the object is reachable under: the function that returns it, or the
        // variable or property it is assigned to.
        let up: ts.Node = node.parent;
        let name: string | undefined;
        while (up && !name) {
          if ((ts.isVariableDeclaration(up) || ts.isFunctionDeclaration(up) || ts.isMethodDeclaration(up) || ts.isPropertyAssignment(up) || ts.isPropertyDeclaration(up)) && up.name && ts.isIdentifier(up.name)) name = up.name.text;
          else if (ts.isReturnStatement(up) || ts.isBlock(up) || ts.isParenthesizedExpression(up) || ts.isArrowFunction(up) || ts.isFunctionExpression(up) || ts.isAsExpression(up) || ts.isSatisfiesExpression(up)) up = up.parent;
          else break;
        }
        if (name) out.set(name, 'jsonwebtoken');
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

// A package on no list: `some-jwt-verifier`, `@acme/jose`. Not the ones that only decode or convert keys.
const JWT_NAME = /(^|[^a-z])(jwts?|jws|jose|oidc|jsonwebtoken|json-?web-?tokens?)([^a-z]|$)/i;
const NOT_A_SIGNER = /^@types\/|decode|jwk-to-pem|eslint|(^|[^a-z])(client|react|vue|browser)([^a-z]|$)/i;
const SIGNATURE_PACKAGE = /['"](?:npm:)?(?:@noble\/(?:curves|ed25519|secp256k1|ed448)|tweetnacl|node-forge|elliptic|libsodium-wrappers(?:-sumo)?|sodium-native|@oslojs\/crypto|@stablelib\/ed25519)(?:[\/@][^'"\n]*)?['"]/;
const TOKENISH = /jwt|jws|token|assertion/i;
/** `sign(data)` given by the caller, `asymmetricSign(...)`, `new SignCommand(...)`; not `Object.assign(`. */
const SIGNS_ELSEWHERE = /(?<!as|de)sign\w{0,40}\s?\(/i;
const JWS_NAME = /^(?:(?:HS|RS|PS|ES)(?:256|384|512)|ES256K|EdDSA|Ed25519|Ed448|ML-DSA-(?:44|65|87))$/;
/** A copy of a library kept in the project, `../libs/jsonwebtoken` (audiobookshelf). */
const VENDORED = /^\.{1,2}\/(?:[^/]+\/)*(?:libs?|vendor|vendored|third[-_]party)\/(jsonwebtoken|jose)(?:\/index(?:\.[cm]?js)?)?$/;

/** `/^(RS256|ES256)$/`: the algorithm names a pattern lets through, when it names them all. */
function patternNames(e: ts.Expression): string[] | undefined {
  if (!ts.isRegularExpressionLiteral(e)) return undefined;
  const m = /^\/\^(?:\((?:\?:)?([\w|-]+)\)|([\w-]+))\$\/$/.exec(e.text);
  const names = (m?.[1] ?? m?.[2])?.split('|');
  return names?.every((v) => JWS_NAME.test(v)) ? names : undefined;
}

export function analyzeFile(
  file: string,
  text: string,
  globals: ReadonlyMap<string, string[]> = new Map(),
  forwarders: ReadonlyMap<string, string> = new Map(),
  link: Linker = { bare: bareSpecifier, exportsOf: () => undefined },
): FileAnalysis {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  const bindings = new Map<string, Binding>();
  const libraries = new Set<string>();
  const valueImports = new Set<string>();
  const sites: Site[] = [];
  const cookies: CookieUse[] = [];
  const constants = new Map<string, ts.Expression>();
  // What is stored under a member name anywhere in the file: `this.x = e`, a class
  // field's initializer, `{ x: e }`. Used only to tell what kind of key `a.x` is.
  const members = new Map<string, ts.Expression[]>();
  const parameters = new Set<string>();
  // References to a library function that the reading below accounts for.
  const consumed = new Set<ts.Node>();
  // `let options;` filled in later: not a parameter, whatever other functions call theirs.
  const uninitialised = new Set<string>();
  // const { algorithm } = credentials  ->  algorithm comes out of `credentials`
  const destructured = new Map<string, ts.Expression>();
  const memberTypes = new Map<string, string[]>();
  const remember = (name: string | undefined, e: ts.Expression) => {
    if (name) append(members, name, e);
  };
  const fileUrls = [...new Set([...text.matchAll(/['"`](https?:\/\/[^'"`\s]+)/g)].map((m) => m[1]!))].slice(0, 20);

  const lineOf = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  // A project-wide constant: `NAME`, or a member of a constant object or enum, `Algs.ES256`.
  const globalOf = (n: ts.Node): string[] | undefined =>
    ts.isIdentifier(n) ? globals.get(n.text)
      : ts.isPropertyAccessExpression(n) && ts.isIdentifier(n.expression)
        ? n.expression.text === 'AlgorithmTypes' && libraries.has('hono/jwt') ? [n.name.text] : globals.get(`${n.expression.text}.${n.name.text}`)
        : undefined;
  // A subpath belongs to its package: 'jose/jwt/verify' is jose.
  const known = (spec: string) => libraryOf(link.bare(spec)) ?? VENDORED.exec(spec)?.[1];
  const unlisted = new Set<string>();
  const noteUnlisted = (spec: string) => {
    const name = /^(@[\w.-]+\/)?[\w][\w.-]*/.exec(link.bare(spec))?.[0];
    if (name && JWT_NAME.test(name) && !NOT_A_SIGNER.test(name)) unlisted.add(name);
  };
  // Modules of the project that hand a library on, under the name they were imported by.
  const namespaces = new Map<string, ModuleExports>();
  // require('jose') and import('jose'), and those of them whose result was followed.
  const loads: { call: ts.CallExpression; library: string }[] = [];
  const accounted = new Set<ts.Node>();
  // `async function jose() { return import('jose'); }`, called as `const { jwtVerify } = await jose()` (open-connector).
  const fieldValues = new Map<string, ts.Expression | undefined>();
  const loaders = new Map<string, { load: ts.Node; library: string; onlyCalled: boolean }>();
  // `Jwt` of hono/utils/jwt is an object with the functions in it, like a namespace import.
  const whatIs = (b: Binding): Binding => (b.library === 'hono/jwt' && b.imported === 'Jwt' ? { ...b, imported: '*' } : b);
  const bind = (name: string, b: Binding) => {
    bindings.set(name, whatIs(b));
    libraries.add(b.library);
    valueImports.add(b.library);
  };
  const bindPattern = (pattern: ts.ObjectBindingPattern, library: string) => {
    for (const el of pattern.elements) {
      if (!ts.isIdentifier(el.name)) continue;
      const imported = el.propertyName && (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName)) ? el.propertyName.text : el.name.text;
      bind(el.name.text, { library, imported });
    }
  };
  /** `require('jose')`, `await import('jose')`, and one member of either. */
  const loadOf = (e: ts.Expression): { call: ts.Node; library: string; member?: string } | undefined => {
    const u = unwrap(e);
    if (ts.isPropertyAccessExpression(u)) {
      const on = loadOf(u.expression);
      return on && !on.member ? (u.name.text === 'default' ? on : { ...on, member: u.name.text }) : undefined;
    }
    const call = ts.isAwaitExpression(u) ? unwrap(u.expression) : u;
    const loader = ts.isCallExpression(call) && ts.isIdentifier(call.expression) ? loaders.get(call.expression.text) : undefined;
    if (loader) return { call, library: loader.library };
    const spec = requireTarget(u);
    const library = spec && known(spec);
    return library ? { call: ts.isAwaitExpression(u) ? unwrap(u.expression) : u, library } : undefined;
  };
  // An import whose names occur only in types (`import { ClientMetadata } from 'openid-client'`
  // without `import type`) loads nothing that is used at run time. Any other occurrence of the
  // name, even an unrelated property of the same name, counts as a use, and so does a name that
  // does not occur at all, so a doubtful case stays a use.
  let valueNames: Set<string> | undefined;
  const typeNames = new Set<string>();
  const usedAsValue = (name: string) => {
    if (!valueNames) {
      valueNames = new Set();
      const inType = (id: ts.Node) => {
        let n = id;
        while (ts.isQualifiedName(n.parent) || (ts.isPropertyAccessExpression(n.parent) && n.parent.expression === n)) n = n.parent;
        const p = n.parent;
        if (ts.isTypeReferenceNode(p) || ts.isTypeQueryNode(p)) return true;
        return ts.isExpressionWithTypeArguments(p) && ts.isHeritageClause(p.parent) &&
          (p.parent.token === ts.SyntaxKind.ImplementsKeyword || ts.isInterfaceDeclaration(p.parent.parent));
      };
      const scan = (n: ts.Node) => {
        if (ts.isImportDeclaration(n)) return;
        if (ts.isIdentifier(n)) (inType(n) ? typeNames : valueNames!).add(n.text);
        ts.forEachChild(n, scan);
      };
      scan(sf);
    }
    return valueNames.has(name) || !typeNames.has(name);
  };

  // ---- pass 1: imports, requires, top-level constants ----
  const collect = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const library = known(node.moduleSpecifier.text);
      if (!library && node.importClause && !node.importClause.isTypeOnly) {
        const c = node.importClause;
        const nb = c.namedBindings;
        const names = [...(c.name ? [c.name.text] : []), ...(nb && ts.isNamespaceImport(nb) ? [nb.name.text] : nb ? nb.elements.filter((e) => !e.isTypeOnly).map((e) => e.name.text) : [])];
        if (names.some(usedAsValue)) noteUnlisted(node.moduleSpecifier.text);
        const ex = link.exportsOf(node.moduleSpecifier.text);
        if (ex) {
          const whole = c.name && lookup(ex, 'default');
          if (whole) bind(c.name!.text, whole);
          if (nb && ts.isNamespaceImport(nb)) namespaces.set(nb.name.text, ex);
          if (nb && ts.isNamedImports(nb)) {
            for (const el of nb.elements) {
              const b = el.isTypeOnly ? undefined : lookup(ex, (el.propertyName ?? el.name).text);
              if (b && usedAsValue(el.name.text)) bind(el.name.text, b);
            }
          }
        }
      }
      if (library) {
        libraries.add(library);
        const clause = node.importClause;
        const named = clause?.namedBindings && ts.isNamedImports(clause.namedBindings) ? clause.namedBindings.elements : undefined;
        const typeOnly =
          !!clause && (clause.isTypeOnly || (!clause.name && !!named && named.length > 0 &&
            named.every((e) => e.isTypeOnly || !usedAsValue(e.name.text))));
        if (!typeOnly) valueImports.add(library);
        // The default or namespace import of a subpath ('jsonwebtoken/lib/timespan') is that
        // file's export, not the library's module object.
        const whole = node.moduleSpecifier.text === library || library === 'hono/jwt' || VENDORED.test(node.moduleSpecifier.text);
        if (clause?.name) bindings.set(clause.name.text, { library, imported: whole ? 'default' : node.moduleSpecifier.text });
        const nb = clause?.namedBindings;
        if (nb && ts.isNamespaceImport(nb)) bindings.set(nb.name.text, { library, imported: whole ? '*' : node.moduleSpecifier.text });
        if (nb && ts.isNamedImports(nb)) {
          for (const el of nb.elements) {
            bindings.set(el.name.text, whatIs({ library, imported: (el.propertyName ?? el.name).text }));
          }
        }
      }
    }
    // import jwt = require('jsonwebtoken')
    if (ts.isImportEqualsDeclaration(node) && !node.isTypeOnly && ts.isExternalModuleReference(node.moduleReference) && ts.isStringLiteral(node.moduleReference.expression)) {
      const library = known(node.moduleReference.expression.text);
      if (library) bind(node.name.text, { library, imported: 'default' });
    }
    // jose ??= await import('jose');  ({ jwtVerify } = await import('jose'));
    if (ts.isBinaryExpression(node) && /^(=|\?\?=|\|\|=)$/.test(node.operatorToken.getText(sf))) {
      const load = loadOf(node.right);
      const left = unwrap(node.left);
      if (load && ts.isIdentifier(left)) {
        bind(left.text, { library: load.library, imported: load.member ?? 'default' });
        accounted.add(load.call);
      } else if (load && !load.member && ts.isObjectLiteralExpression(left) && left.properties.every((p) => ts.isShorthandPropertyAssignment(p))) {
        for (const p of left.properties) if (ts.isShorthandPropertyAssignment(p)) bind(p.name.text, { library: load.library, imported: p.name.text });
        accounted.add(load.call);
      }
    }
    // import('jose').then(({ jwtVerify }) => ...)
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === 'then' && node.arguments[0]) {
      const load = loadOf(node.expression.expression);
      const then = unwrap(node.arguments[0]);
      const param = ts.isArrowFunction(then) || ts.isFunctionExpression(then) ? then.parameters[0]?.name : undefined;
      if (load && !load.member && param && !ts.isArrayBindingPattern(param)) {
        if (ts.isIdentifier(param)) bind(param.text, { library: load.library, imported: '*' });
        else bindPattern(param, load.library);
        accounted.add(load.call);
      }
    }
    if (ts.isVariableDeclaration(node) && !node.initializer && ts.isIdentifier(node.name)) uninitialised.add(node.name.text);
    if (ts.isVariableDeclaration(node) && node.initializer) {
      const init = node.initializer;
      // require('x') as typeof import('x') is still require('x').
      const load = loadOf(init);
      const own = load ? undefined : requireTarget(unwrap(init));
      const ex = own ? link.exportsOf(own) : undefined;
      const from = unwrap(init);
      const module = ts.isIdentifier(from) ? bindings.get(from.text) : undefined;
      if (load) {
        libraries.add(load.library);
        valueImports.add(load.library);
        if (ts.isIdentifier(node.name)) {
          bind(node.name.text, { library: load.library, imported: load.member ?? 'default' });
          accounted.add(load.call);
        }
        if (ts.isObjectBindingPattern(node.name) && !load.member) {
          bindPattern(node.name, load.library);
          accounted.add(load.call);
        }
      } else if (ex) {
        // const { jwt } = require('./tokens'), where ./tokens hands the library on
        const whole = ex.named.get('=');
        if (ts.isIdentifier(node.name)) {
          if (whole) bind(node.name.text, whole);
          else namespaces.set(node.name.text, ex);
        } else if (ts.isObjectBindingPattern(node.name)) {
          for (const el of node.name.elements) {
            const b = lookup(ex, (el.propertyName ?? el.name).getText(sf));
            if (b && ts.isIdentifier(el.name)) bind(el.name.text, b);
          }
        }
      } else if (module && ts.isObjectBindingPattern(node.name) && (module.imported === 'default' || module.imported === '*')) {
        bindPattern(node.name, module.library); // const { verify } = jwt
      } else if (ts.isIdentifier(node.name)) {
        // const verifyJwt = promisify(jwt.verify)  /  jwt.verify.bind(jwt)  /  jwt.verify
        let target = unwrap(init);
        if (ts.isCallExpression(target) && /^(util\.)?promisify$/.test(target.expression.getText(sf)) && target.arguments[0]) target = unwrap(target.arguments[0]);
        if (ts.isCallExpression(target) && ts.isPropertyAccessExpression(target.expression) && target.expression.name.text === 'bind') target = unwrap(target.expression.expression);
        const owner = ts.isPropertyAccessExpression(target) && ts.isIdentifier(target.expression) ? bindings.get(target.expression.text) : undefined;
        const direct = ts.isIdentifier(target) && target !== unwrap(init) ? bindings.get(target.text) : undefined;
        if (owner && (owner.imported === 'default' || owner.imported === '*') && ts.isPropertyAccessExpression(target)) {
          bindings.set(node.name.text, { library: owner.library, imported: target.name.text });
          consumed.add(target);
        } else if (direct) {
          bindings.set(node.name.text, direct);
          consumed.add(target);
        }
        constants.set(node.name.text, init);
      } else if (ts.isObjectBindingPattern(node.name)) {
        for (const el of node.name.elements) if (ts.isIdentifier(el.name)) destructured.set(el.name.text, init);
      }
    }
    // A library loaded anywhere, e.g. `oauth ??= require('oauth4webapi') as OAuth`, is used
    // even when no binding can be followed.
    const spec = ts.isCallExpression(node) ? requireTarget(node) : undefined;
    if (spec) {
      const loaded = known(spec);
      if (!loaded) noteUnlisted(spec);
      if (loaded) {
        // What a loader function hands out is followed at its calls, when nothing else is done with it.
        if (![...loaders.values()].some((l) => l.load === node && l.onlyCalled)) loads.push({ call: node as ts.CallExpression, library: loaded });
        libraries.add(loaded);
        valueImports.add(loaded);
      }
    }
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && loaders.has(node.expression.text)) {
      loads.push({ call: node, library: loaders.get(node.expression.text)!.library });
    }
    if (ts.isParameter(node)) {
      if (ts.isIdentifier(node.name)) parameters.add(node.name.text);
      if (ts.isObjectBindingPattern(node.name)) for (const el of node.name.elements) if (ts.isIdentifier(el.name)) parameters.add(el.name.text);
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isPropertyAccessExpression(node.left)) {
      remember(node.left.name.text, node.right);
    }
    if (ts.isPropertyDeclaration(node) || (ts.isParameter(node) && ts.isIdentifier(node.name))) {
      const name = ts.isIdentifier(node.name) || ts.isPrivateIdentifier(node.name) ? node.name.text : undefined;
      if (name && node.type) append(memberTypes, name, node.type.getText(sf));
      if (ts.isPropertyDeclaration(node) && node.initializer) remember(name, node.initializer);
    }
    if (ts.isPropertyAssignment(node)) remember(ts.isIdentifier(node.name) || ts.isStringLiteral(node.name) ? node.name.text : undefined, node.initializer);
    if (ts.isShorthandPropertyAssignment(node)) remember(node.name.text, node.name);
    ts.forEachChild(node, collect);
  };
  findLoaders();
  collect(sf);

  // ---- helpers ----
  /** Functions of the file without parameters that do nothing but load a library. */
  function findLoaders(): void {
    if (!/\bimport\s*\(|\brequire\s*\(/.test(text)) return;
    const returned = (body: ts.Node | undefined): ts.Expression | undefined => {
      if (body && !ts.isBlock(body)) return body as ts.Expression;
      const only = body && ts.isBlock(body) && body.statements.length === 1 ? body.statements[0]! : undefined;
      return only && ts.isReturnStatement(only) ? only.expression : undefined;
    };
    const add = (name: ts.Identifier, fn: ts.FunctionLikeDeclaration, exported: boolean) => {
      const what = fn.parameters.length ? undefined : returned(fn.body);
      if (!what) return;
      const at = unwrap(what);
      const load = ts.isAwaitExpression(at) ? unwrap(at.expression) : at;
      const spec = requireTarget(load);
      const library = spec && known(spec);
      if (!library) return;
      let onlyCalled = !exported;
      let declarations = 0;
      const look = (n: ts.Node) => {
        if (ts.isIdentifier(n) && n.text === name.text) {
          const p = n.parent;
          if ((ts.isFunctionDeclaration(p) || ts.isVariableDeclaration(p) || ts.isParameter(p) || ts.isBindingElement(p)) && p.name === n) declarations++;
          else if (!(ts.isCallExpression(p) && p.expression === n) && !(ts.isPropertyAccessExpression(p) && p.name === n)) onlyCalled = false;
        }
        n.forEachChild(look);
      };
      look(sf);
      if (declarations === 1) loaders.set(name.text, { load, library, onlyCalled });
    };
    const isExported = (n: ts.Node) => ts.canHaveModifiers(n) && !!ts.getModifiers(n)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
    for (const st of sf.statements) {
      if (ts.isFunctionDeclaration(st) && st.name) add(st.name, st, isExported(st));
      if (ts.isVariableStatement(st)) {
        for (const d of st.declarationList.declarations) {
          const fn = d.initializer && unwrap(d.initializer);
          if (ts.isIdentifier(d.name) && fn && (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn))) add(d.name, fn, isExported(st));
        }
      }
    }
  }

  /**
   * `this.algorithm`, when the file settles it: a private or readonly field that is given an algorithm
   * name and never set again, or one set only in the constructor from a parameter with such a default, in a
   * class that stays in the file and is never built with that argument (mirotalk).
   */
  function fieldValue(e: ts.PropertyAccessExpression): ts.Expression | undefined {
    let cls: ts.Node | undefined = e.parent;
    while (cls && !ts.isClassLike(cls)) cls = cls.parent;
    if (!cls || !ts.isClassLike(cls)) return undefined;
    const key = `${cls.pos}.${e.name.text}`;
    if (!fieldValues.has(key)) fieldValues.set(key, readField(cls, e.name.text));
    return fieldValues.get(key);
  }
  function readField(cls: ts.ClassLikeDeclaration, field: string): ts.Expression | undefined {
    const algorithm = (x: ts.Expression | undefined) => (x && ts.isStringLiteralLike(unwrap(x)) && JWS_NAME.test((unwrap(x) as ts.StringLiteralLike).text) ? unwrap(x) : undefined);
    const sets: ts.BinaryExpression[] = [];
    const uses: ts.Identifier[] = [];
    const look = (n: ts.Node) => {
      if (ts.isBinaryExpression(n) && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment && memberOf(unwrap(n.left)) === field) sets.push(n);
      if (cls.name && ts.isIdentifier(n) && n.text === cls.name.text && n !== cls.name) uses.push(n);
      n.forEachChild(look);
    };
    look(sf);
    const declared = cls.members.find((m): m is ts.PropertyDeclaration => ts.isPropertyDeclaration(m) && m.name.getText(sf) === field);
    if (declared?.initializer) {
      const fixed = ts.isPrivateIdentifier(declared.name) || declared.modifiers?.some((m) => m.kind === ts.SyntaxKind.PrivateKeyword || m.kind === ts.SyntaxKind.ReadonlyKeyword);
      return fixed && !sets.length ? algorithm(declared.initializer) : undefined;
    }
    const build = cls.members.find((m): m is ts.ConstructorDeclaration => ts.isConstructorDeclaration(m) && !!m.body);
    const set = sets.length === 1 ? sets[0]! : undefined;
    if (!build || !set || set.operatorToken.kind !== ts.SyntaxKind.EqualsToken || !ts.isIdentifier(set.right)) return undefined;
    if (!ts.isExpressionStatement(set.parent) || set.parent.parent !== build.body) return undefined;
    const name = set.right.text;
    const index = build.parameters.findIndex((p) => ts.isIdentifier(p.name) && p.name.text === name);
    const value = algorithm(build.parameters[index]?.initializer);
    const exported = ts.isClassExpression(cls) || !!ts.getModifiers(cls)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
    const built = uses.every((n) => ts.isNewExpression(n.parent) && n.parent.expression === n && (n.parent.arguments ?? []).length <= index && !n.parent.arguments?.some(ts.isSpreadElement));
    return value && !exported && uses.length && built ? value : undefined;
  }

  /** What an object spread adds, when it is written in the call: `...(aud ? { audience: aud } : {})`. */
  function writtenSpread(e: ts.Expression, name: string): boolean {
    const u = unwrap(e);
    if (ts.isConditionalExpression(u)) return writtenSpread(u.whenTrue, name) && writtenSpread(u.whenFalse, name);
    if (ts.isBinaryExpression(u) && u.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) return writtenSpread(u.right, name);
    if (ts.isIdentifier(u) && u.text === 'undefined') return true;
    return ts.isObjectLiteralExpression(u) && u.properties.every((p) =>
      ts.isSpreadAssignment(p) ? writtenSpread(p.expression, name) : p.name !== undefined && !ts.isComputedPropertyName(p.name) && propName(p.name) !== name);
  }

  function requireTarget(e: ts.Expression): string | undefined {
    // const { jwtVerify } = await import('jose')
    if (ts.isAwaitExpression(e)) return requireTarget(e.expression);
    if (!ts.isCallExpression(e) || !e.arguments[0]) return undefined;
    const by = e.expression;
    const loads = by.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(by) && (by.text === 'require' || requires(by.text)));
    if (!loads) return undefined;
    // const name = 'jose'; await import(name)
    const spec = ts.isIdentifier(e.arguments[0]) ? constants.get(e.arguments[0].text) : e.arguments[0];
    return spec && ts.isStringLiteralLike(unwrap(spec)) ? (unwrap(spec) as ts.StringLiteralLike).text : undefined;
  }

  /** const req = createRequire(import.meta.url) */
  function requires(name: string): boolean {
    const made = constants.get(name);
    return !!made && ts.isCallExpression(made) && /(^|\.)createRequire$/.test(made.expression.getText(sf));
  }

  function unwrap(e: ts.Expression): ts.Expression {
    let cur = e;
    while (
      ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isTypeAssertionExpression(cur) ||
      ts.isNonNullExpression(cur) ||
      ts.isSatisfiesExpression(cur)
    ) {
      cur = cur.expression;
    }
    return cur;
  }

  const resolve = (e: ts.Expression | undefined, depth = 0): ts.Expression | undefined => {
    if (!e) return undefined;
    const u = unwrap(e);
    if (ts.isIdentifier(u) && depth < 3 && constants.has(u.text)) return resolve(constants.get(u.text), depth + 1);
    if (ts.isPropertyAccessExpression(u) && u.expression.kind === ts.SyntaxKind.ThisKeyword) return fieldValue(u) ?? u;
    // Object.freeze([...]) reads as the array it wraps.
    if (
      ts.isCallExpression(u) && u.arguments.length === 1 && ts.isPropertyAccessExpression(u.expression) &&
      u.expression.getText(sf) === 'Object.freeze'
    ) {
      return resolve(u.arguments[0], depth);
    }
    return u;
  };

  const asObject = (e: ts.Expression | undefined): ts.ObjectLiteralExpression | undefined => {
    const r = resolve(e);
    return r && ts.isObjectLiteralExpression(r) ? r : undefined;
  };

  const prop = (obj: ts.ObjectLiteralExpression | undefined, name: string): ts.Expression | undefined => {
    if (!obj) return undefined;
    for (const p of obj.properties) {
      if (ts.isPropertyAssignment(p) && propName(p.name) === name) return p.initializer;
      if (ts.isShorthandPropertyAssignment(p) && p.name.text === name) return p.name;
    }
    return undefined;
  };
  const propName = (n: ts.PropertyName) =>
    ts.isIdentifier(n) || ts.isStringLiteral(n) ? n.text : undefined;
  const hasSpread = (obj: ts.ObjectLiteralExpression | undefined) =>
    !!obj?.properties.some((p) => ts.isSpreadAssignment(p));

  /** Where a value that is not a literal comes from. `a ?? b` and `a || b` go by `a`. */
  function sourceOf(e: ts.Expression | undefined, depth = 0): AlgorithmSource | undefined {
    let r = e && unwrap(e);
    if (r && ts.isAwaitExpression(r)) r = unwrap(r.expression);
    while (r && ts.isBinaryExpression(r) && (r.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken || r.operatorToken.kind === ts.SyntaxKind.BarBarToken)) r = unwrap(r.left);
    if (!r) return undefined;
    const src = r.getText(sf);
    if (/process\.env|configService|config\.get|getOrThrow/i.test(src)) return 'configuration';
    if (ts.isPropertyAccessExpression(r) && r.name.text === 'alg' && /key|jwk/i.test(r.expression.getText(sf))) return 'key';
    let root: ts.Expression = r;
    while (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root) || ts.isNonNullExpression(root)) root = root.expression;
    if (root.kind === ts.SyntaxKind.ThisKeyword) return 'field';
    if (ts.isIdentifier(root) && depth < 3) {
      // A local taken from something else: follow it to where it came from.
      const from = constants.get(root.text) ?? destructured.get(root.text);
      if (from) return sourceOf(from, depth + 1);
      if (parameters.has(root.text) && !uninitialised.has(root.text)) return 'caller';
    }
    return undefined;
  }
  const unresolved = (why: string, from?: ts.Expression): Algorithms => {
    const source = sourceOf(from);
    return { kind: 'unresolved', why, ...(source ? { source } : {}) };
  };

  function enclosing(n: ts.Node): ts.Node {
    let c = n;
    while (c.parent && !ts.isFunctionLike(c)) c = c.parent;
    return c;
  }

  // `if (!/^(RS256|ES256)$/.test(alg)) return ...;` or `if (!ALLOWED.includes(alg)) throw ...;`
  // before `algorithms: [alg]` says what `alg` can be from there on (TREK).
  type Guard = { name: string; values: string[]; from: number; to: number };
  const guards = new Map<ts.Node, { list: Guard[]; written: Map<string, number[]> }>(); // and where each name is assigned
  function guardOf(e: ts.Expression): string[] | undefined {
    const u = unwrap(e);
    if (!ts.isIdentifier(u) && !ts.isPropertyAccessExpression(u)) return undefined;
    const fn = enclosing(u);
    let known = guards.get(fn);
    if (!known) {
      const list: Guard[] = [];
      const written = new Map<string, number[]>();
      guards.set(fn, (known = { list, written }));
      const look = (n: ts.Node): void => {
        if (ts.isBinaryExpression(n) && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
          append(written, n.left.getText(sf), n.pos);
        }
        if (n !== fn && ts.isFunctionLike(n)) return;
        if (ts.isIfStatement(n)) {
          const last = ts.isBlock(n.thenStatement) ? n.thenStatement.statements.at(-1) : n.thenStatement;
          if (last && (ts.isReturnStatement(last) || ts.isThrowStatement(last))) {
            const terms: ts.Expression[] = [];
            const todo = [n.expression];
            for (let t = todo.pop(); t; t = todo.pop()) {
              t = unwrap(t);
              if (ts.isBinaryExpression(t) && t.operatorToken.kind === ts.SyntaxKind.BarBarToken) todo.push(t.left, t.right);
              else terms.push(t);
            }
            for (const t of terms) {
              if (!ts.isPrefixUnaryExpression(t) || t.operator !== ts.SyntaxKind.ExclamationToken) continue;
              const c = unwrap(t.operand);
              if (!ts.isCallExpression(c) || !ts.isPropertyAccessExpression(c.expression) || !c.arguments[0]) continue;
              const allowed = c.expression.name.text === 'test' ? patternNames(unwrap(c.expression.expression))
                : c.expression.name.text === 'includes' ? readAlgorithms(c.expression.expression) : undefined;
              const values = Array.isArray(allowed) ? allowed : allowed?.kind === 'literal' ? allowed.values : [];
              if (values.length && values.every((v) => JWS_NAME.test(v))) list.push({ name: unwrap(c.arguments[0]).getText(sf), values, from: n.end, to: n.parent.end });
            }
          }
        }
        n.forEachChild(look);
      };
      look(fn);
    }
    const name = u.getText(sf);
    const root = name.split(/[.?]/)[0]!;
    const set = [...(known.written.get(name) ?? []), ...(known.written.get(root) ?? [])];
    return known.list.find((g) => g.name === name && g.from <= u.pos && u.end <= g.to && !set.some((at) => at >= g.from && at < u.pos))?.values;
  }

  function readAlgorithms(e: ts.Expression | undefined, optionsNode?: ts.Expression, name = 'algorithms'): Algorithms {
    if (!e) {
      if (optionsNode && !asObject(optionsNode)) return unresolved('options are not an object literal in this file', resolve(optionsNode));
      const spread = asObject(optionsNode)?.properties.find((p): p is ts.SpreadAssignment => ts.isSpreadAssignment(p) && !writtenSpread(p.expression, name));
      if (spread) return unresolved('options are spread from another object', spread.expression);
      return { kind: 'absent' };
    }
    const r = resolve(e)!;
    if (ts.isStringLiteral(r) || ts.isNoSubstitutionTemplateLiteral(r)) return { kind: 'literal', values: [r.text] };
    if (globalOf(r)) return { kind: 'literal', values: globalOf(r)! };
    if (ts.isArrayLiteralExpression(r)) {
      const values: string[] = [];
      for (const el of r.elements) {
        const v = resolve(ts.isSpreadElement(el) ? el.expression : el);
        // A spread of a same-file array constant contributes its literals.
        const inner = v && ts.isSpreadElement(el) && ts.isArrayLiteralExpression(v) ? v.elements.map((x) => resolve(x)) : undefined;
        if (inner && inner.every((x) => x && (ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x)))) {
          values.push(...inner.map((x) => (x as ts.StringLiteral).text));
        } else if (v && (ts.isStringLiteral(v) || ts.isNoSubstitutionTemplateLiteral(v))) values.push(v.text);
        else if (v && globalOf(v)) values.push(...globalOf(v)!);
        else if (guardOf(el)) values.push(...guardOf(el)!);
        else return unresolved(`algorithm list has an entry that is not a literal: ${el.getText(sf).slice(0, 40)}`, v);
      }
      return { kind: 'literal', values };
    }
    const src = r.getText(sf);
    if (/process\.env|configService|config\.get|getOrThrow/i.test(src)) {
      return { kind: 'unresolved', why: `set from configuration: ${src.slice(0, 60)}`, source: 'configuration' };
    }
    return unresolved(`not a literal: ${src.slice(0, 60)}`, r);
  }

  /** One option of a call. `test ? { expiresIn } : undefined` is read when both branches say the same. */
  function readOption(options: ts.Expression | undefined, name: string, depth = 0): Algorithms {
    const r = resolve(options);
    if (r && ts.isConditionalExpression(r)) {
      // Conditions chained through constants double at every step.
      if (depth > 2) return unresolved('options differ by a condition', r);
      const [a, b] = [readOption(r.whenTrue, name, depth + 1), readOption(r.whenFalse, name, depth + 1)];
      return JSON.stringify(a) === JSON.stringify(b) ? a : unresolved('options differ by a condition', r);
    }
    if (r && ts.isIdentifier(r) && r.text === 'undefined') return { kind: 'absent' };
    return readAlgorithms(prop(asObject(options), name), options, name);
  }

  function keyKindOf(e: ts.Expression | undefined, depth = 0): KeyKind {
    if (!e) return 'unknown';
    // The name the code gives the key says more than what it is read from:
    // `const secretKey = process.env.CALENDSO_ENCRYPTION_KEY`.
    const own = unwrap(e);
    // `const jwtSecret = JSON.parse(process.env.JWT_SECRET); verify(t, jwtSecret.key)`: a record that says
    // elsewhere what kind of key it holds, often an RSA public key (nhost). Its name proves nothing.
    if (ts.isPropertyAccessExpression(own) && !/secret/i.test(own.name.text) && keyKindByText(own) === 'secret' && /^JSON\.parse\(/.test(resolve(own.expression)?.getText(sf) ?? '')) return 'unknown';
    if (ts.isIdentifier(own) || ts.isPropertyAccessExpression(own)) {
      const named = keyKindByText(own);
      // `const secret = readFileSync('./public.pem')`: what is read outweighs the name.
      if (named === 'secret' && /\.pem\b|\.crt\b|public_?key|BEGIN (?:[A-Z]+ )?PUBLIC/i.test(ts.isIdentifier(own) ? resolve(own)!.getText(sf) : '')) return 'public-key';
      if (named !== 'unknown') return named;
    }
    const r = resolve(e)!;
    const direct = keyKindByText(r);
    if (direct !== 'unknown' || depth > 2) return direct;
    // `this.keySet`, `context.key`, or a parameter: go by what the file stores under
    // that name, or by its declared type, when every such place agrees.
    const name = ts.isPropertyAccessExpression(r) ? r.name.text : ts.isIdentifier(r) ? r.text : undefined;
    if (!name) return 'unknown';
    const kinds = new Set<KeyKind>();
    if (ts.isPropertyAccessExpression(r)) {
      for (const init of members.get(name) ?? []) {
        if (init !== r) kinds.add(keyKindOf(init, depth + 1));
      }
    }
    for (const type of memberTypes.get(name) ?? []) {
      if (/createRemoteJWKSet|createLocalJWKSet|JWTVerifyGetKey|GetKeyFunction/.test(type)) kinds.add('jwks');
    }
    kinds.delete('unknown');
    return kinds.size === 1 ? [...kinds][0]! : 'unknown';
  }
  function keyKindByText(r: ts.Expression): KeyKind {
    const src = r.getText(sf);
    if (ts.isArrowFunction(r) || ts.isFunctionExpression(r)) return 'jwks';
    if (/jwks|JWKS|secretOrKeyProvider|passportJwtSecret|expressJwtSecret|getSigningKey|createRemoteJWKSet|createLocalJWKSet/.test(src)) return 'jwks';
    if (/public|PUBLIC|\.pem|cert|BEGIN [A-Z ]{0,40}KEY|private|PRIVATE/.test(src)) return 'public-key';
    if (/secret|TextEncoder|Buffer\.from|encryption_?key|hmac_?key|signing_?secret/i.test(src)) return 'secret';
    return 'unknown';
  }

  /** As keyKindOf, where a function hands back the key and a string written in the code is a shared secret. */
  function keyOrSecret(e: ts.Expression | undefined): KeyKind {
    const r = resolve(e);
    if (r && (ts.isArrowFunction(r) || ts.isFunctionExpression(r))) {
      const body = r.body.getText(sf);
      if (!ts.isBlock(r.body)) return keyOrSecret(r.body);
      return /jwks|getSigningKey/i.test(body) ? 'jwks' : /public|\.pem|cert/i.test(body) ? 'public-key' : /secret/i.test(body) ? 'secret' : 'unknown';
    }
    const kind = keyKindOf(e);
    if (kind !== 'unknown' || !r) return kind;
    const last = ts.isBinaryExpression(r) && /^(\?\?|\|\|)$/.test(r.operatorToken.getText(sf)) ? unwrap(r.right) : r;
    return ts.isStringLiteralLike(last) && last.text && !/BEGIN /.test(last.text) ? 'secret' : 'unknown';
  }

  /** Whether the expression is the plugin @fastify/jwt; calling the result marks that use as read. */
  function fastifyJwtPlugin(e: ts.Expression): (() => void) | undefined {
    let u = unwrap(e);
    const load = loadOf(u);
    if (load) return load.library === '@fastify/jwt' ? () => accounted.add(load.call) : undefined;
    while (ts.isPropertyAccessExpression(u) && u.name.text === 'default') u = unwrap(u.expression);
    if (!ts.isIdentifier(u) || bindings.get(u.text)?.library !== '@fastify/jwt') return undefined;
    const name = u;
    return () => [name, unwrap(e), name.parent].forEach((n) => consumed.add(n));
  }

  /** `x.verify` and `x['verify']`: "verify". */
  function memberOf(e: ts.Expression): string | undefined {
    if (ts.isPropertyAccessExpression(e)) return e.name.text;
    return ts.isElementAccessExpression(e) && ts.isStringLiteralLike(e.argumentExpression) ? e.argumentExpression.text : undefined;
  }

  const push = (
    node: ts.Node,
    library: string,
    role: Site['role'],
    api: string,
    algorithms: Algorithms,
    key: KeyKind,
  ) => {
    const callee = (node as ts.CallExpression).expression;
    if (callee) consumed.add(unwrap(callee));
    const anchor = callee && ts.isPropertyAccessExpression(callee) ? callee.name : node;
    // Issuer and URLs named in the call or in the options object it resolves to.
    let issuer: string | undefined;
    const urls: string[] = [];
    const scan = (n: ts.Node, depth = 0) => {
      if (ts.isPropertyAssignment(n) && /^(issuer|iss|issuerBaseURL|jwksUri|jwksUrl|jwks_uri)$/.test(propName(n.name) ?? '')) {
        issuer ??= n.initializer.getText(sf).replace(/\s+/g, ' ').slice(0, 120);
      }
      if (ts.isShorthandPropertyAssignment(n) && /^(issuer|iss|jwksUri)$/.test(n.name.text)) {
        issuer ??= (resolve(n.name) ?? n.name).getText(sf).replace(/\s+/g, ' ').slice(0, 120);
      }
      if ((ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) && /^https?:\/\//.test(n.text)) urls.push(n.text);
      // Follow a variable to its same-file initializer (options object, JWKS getter).
      if (ts.isIdentifier(n) && depth < 2) {
        const target = resolve(n);
        if (target && target !== n) scan(target, depth + 1);
      }
      n.forEachChild((c) => scan(c, depth));
    };
    scan(node);
    sites.push({
      file, line: lineOf(anchor), library, role, api, algorithms, key,
      ...(issuer ? { issuer } : {}),
      ...(urls.length ? { urls: [...new Set(urls)] } : {}),
      ...(fileUrls.length ? { fileUrls } : {}),
    });
  };

  const bindingOf = (callee: ts.Expression): { binding: Binding; member?: string } | undefined => {
    const e = unwrap(callee);
    if (ts.isIdentifier(e)) {
      const b = bindings.get(e.text);
      return b ? { binding: b } : undefined;
    }
    const member = memberOf(e);
    if (!member) return undefined;
    // const jwt = await import('jsonwebtoken'); jwt.default.sign(...)
    let on = unwrap((e as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression);
    if (ts.isPropertyAccessExpression(on) && on.name.text === 'default') on = unwrap(on.expression);
    if (ts.isIdentifier(on)) {
      const b = bindings.get(on.text);
      if (b) return { binding: b, member };
      const ex = namespaces.get(on.text);
      const x = ex && lookup(ex, member);
      if (x) {
        libraries.add(x.library);
        valueImports.add(x.library);
        return { binding: x };
      }
      return undefined;
    }
    // require('jsonwebtoken').verify(...), (await import('jose')).jwtVerify(...)
    const load = loadOf(on);
    if (load && !load.member) {
      accounted.add(load.call);
      return { binding: { library: load.library, imported: '*' }, member };
    }
    // tokens.jose.jwtVerify(...), where `tokens` is a module of the project that hands jose on
    const within = ts.isPropertyAccessExpression(on) ? bindingOf(on) : undefined;
    return within && !within.member && /^(default|\*)$/.test(within.binding.imported) ? { binding: within.binding, member } : undefined;
  };

  const importsAny = (...libs: string[]) => libs.some((l) => libraries.has(l));
  // class JwtStrategy extends PassportStrategy(Strategy) { constructor(o) { super({ ...o }) } }
  // with Strategy from passport-jwt: the options may come from elsewhere, the strategy is here.
  const extendsPassportJwt = (n: ts.Node) => {
    let c: ts.Node | undefined = n.parent;
    while (c && !ts.isClassLike(c)) c = c.parent;
    const heritage = c && ts.isClassLike(c) ? c.heritageClauses?.find((h) => h.token === ts.SyntaxKind.ExtendsKeyword) : undefined;
    if (!heritage) return false;
    let found = false;
    const look = (x: ts.Node) => {
      if (ts.isIdentifier(x)) {
        const b = bindings.get(x.text);
        if (b?.library === 'passport-jwt' && b.imported === 'Strategy') found = true;
      }
      if (ts.isPropertyAccessExpression(x) && x.name.text === 'Strategy' && ts.isIdentifier(x.expression) && bindings.get(x.expression.text)?.library === 'passport-jwt') found = true;
      x.forEachChild(look);
    };
    heritage.types.forEach(look);
    return found;
  };

  // ---- pass 2: call sites ----
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const args = node.arguments ?? ts.factory.createNodeArray<ts.Expression>();
      const callee = node.expression;
      const bound = bindingOf(callee);
      // The exported function actually being called, e.g. "verify".
      let fn = bound ? (bound.member ?? bound.binding.imported) : undefined;
      let lib = bound?.binding.library;
      // crypto.jwt().verify(...) where the project's `jwt` hands out the library's functions.
      if (!bound && forwarders.size && ts.isPropertyAccessExpression(callee) && /^(sign|verify)$/.test(callee.name.text)) {
        let via = unwrap(callee.expression);
        if (ts.isCallExpression(via) && via.arguments.length === 0) via = unwrap(via.expression);
        const name = ts.isIdentifier(via) ? via.text : ts.isPropertyAccessExpression(via) ? via.name.text : undefined;
        const forwarded = name ? forwarders.get(name) : undefined;
        if (forwarded) {
          lib = forwarded;
          fn = callee.name.text;
          libraries.add(forwarded);
          valueImports.add(forwarded);
        }
      }

      // jsonwebtoken
      if (lib === 'jsonwebtoken' && (fn === 'verify' || fn === 'sign')) {
        const opts = args[2] && !ts.isArrowFunction(args[2]) && !ts.isFunctionExpression(args[2]) ? args[2] : undefined;
        if (fn === 'verify') {
          push(node, lib, 'verify', 'jsonwebtoken.verify', readOption(opts, 'algorithms'), keyKindOf(args[1]));
        } else {
          push(node, lib, 'sign', 'jsonwebtoken.sign', args.some(ts.isSpreadElement) ? SPREAD : readOption(opts, 'algorithm'), keyKindOf(args[1]));
        }
      }

      // jose
      if (lib === 'jose' && fn && /^(jwtVerify|compactVerify|flattenedVerify|generalVerify)$/.test(fn)) {
        const o = asObject(args[2]);
        push(node, lib, 'verify', `jose.${fn}`, readAlgorithms(prop(o, 'algorithms'), args[2]), keyKindOf(args[1]));
      }
      if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(callee) &&
        callee.name.text === 'setProtectedHeader' &&
        importsAny('jose')
      ) {
        // The class the chain starts from: new SignJWT(...).setIssuer(...).setProtectedHeader(...)
        let root: ts.Expression = callee.expression;
        let signedWith: ts.Expression | undefined;
        while (ts.isCallExpression(root) && ts.isPropertyAccessExpression(root.expression)) {
          if (root.expression.name.text === 'addSignature') signedWith ??= root.arguments[0];
          root = root.expression.expression;
        }
        const made = ts.isNewExpression(root) ? bindingOf(root.expression) : undefined;
        if (made && ts.isNewExpression(root)) consumed.add(unwrap(root.expression));
        const cls = made?.binding.library === 'jose' ? (made.member ?? made.binding.imported) : undefined;
        // .sign(key) further along the same chain.
        let up: ts.Node = node;
        while (ts.isPropertyAccessExpression(up.parent) && ts.isCallExpression(up.parent.parent)) {
          if (up.parent.name.text === 'sign') signedWith ??= up.parent.parent.arguments[0];
          up = up.parent.parent;
        }
        // EncryptJWT and the *Encrypt classes build JWE: their "alg" is key management, not a signature.
        if (!cls || !/Encrypt/.test(cls)) {
          const o = asObject(args[0]);
          push(node, 'jose', 'sign', `jose ${cls && /Sign/.test(cls) ? cls : 'SignJWT'}.setProtectedHeader`, readAlgorithms(prop(o, 'alg'), args[0], 'alg'), keyKindOf(signedWith));
        }
      }

      // oidc-provider: new Provider(issuer, configuration)
      if (ts.isNewExpression(node) && lib === 'oidc-provider' && (fn === 'default' || fn === 'Provider')) {
        const cfg = asObject(args[1]);
        const unreadable = (why: string): Algorithms => ({ kind: 'unresolved', why });
        const opaque = !cfg ? 'configuration is not an object literal in this file' : undefined;
        // What the server may sign ID tokens with. Library default when not set.
        const jwa = prop(cfg, 'enabledJWA');
        const enabledExpr = prop(asObject(jwa), 'idTokenSigningAlgValues');
        const enabled: Algorithms = opaque
          ? unreadable(opaque)
          : enabledExpr
            ? readAlgorithms(enabledExpr)
            : jwa && !asObject(jwa)
              ? unreadable('enabledJWA is not an object literal in this file')
              : hasSpread(cfg) || hasSpread(asObject(jwa))
                ? unreadable('configuration is spread from another object')
                : { kind: 'literal', values: [...OIDC_PROVIDER_DEFAULT_ID_TOKEN_ALGS] };
        push(node, lib, 'issue', 'oidc-provider enabledJWA.idTokenSigningAlgValues', enabled, 'public-key');
        // What it signs with for a client that does not ask for something else.
        const defaults = prop(cfg, 'clientDefaults');
        const defExpr = prop(asObject(defaults), 'id_token_signed_response_alg');
        const signs: Algorithms = opaque
          ? unreadable(opaque)
          : defExpr
            ? readAlgorithms(defExpr)
            : defaults && (!asObject(defaults) || hasSpread(asObject(defaults)))
              ? unreadable('clientDefaults could not be read in this file')
              : hasSpread(cfg)
                ? unreadable('configuration is spread from another object')
                : { kind: 'literal', values: ['RS256'] };
        push(node, lib, 'sign', 'oidc-provider default id_token_signed_response_alg', signs, 'public-key');
      }

      // better-auth: jwt({ jwks: { keyPairConfig: { alg } } }) from 'better-auth/plugins' signs the
      // tokens the plugin issues (and the OAuth provider's ID tokens) with that key. The default
      // key is EdDSA (measured on 1.7.31, see results/libraries.*).
      if (ts.isCallExpression(node) && lib === 'better-auth' && fn === 'jwt') {
        const unreadable = (why: string): Algorithms => ({ kind: 'unresolved', why });
        const o = asObject(args[0]);
        const jwks = prop(o, 'jwks');
        const pair = prop(asObject(jwks), 'keyPairConfig');
        const algExpr = prop(asObject(pair), 'alg');
        const algorithms: Algorithms =
          args[0] && !o
            ? unreadable('options are not an object literal in this file')
            : algExpr
              ? readAlgorithms(algExpr)
              : (jwks && !asObject(jwks)) || (pair && !asObject(pair))
                ? unreadable('jwks.keyPairConfig could not be read in this file')
                : hasSpread(o) || hasSpread(asObject(jwks)) || hasSpread(asObject(pair))
                  ? unreadable('options are spread from another object')
                  : { kind: 'literal', values: ['EdDSA'] };
        push(node, lib, 'sign', 'better-auth jwt plugin keyPairConfig.alg', algorithms, 'public-key');
      }

      // passport-jwt: new Strategy({...}) or, in NestJS, super({...})
      const isPassportNew = ts.isNewExpression(node) && lib === 'passport-jwt' && fn === 'Strategy';
      const isNestSuper =
        ts.isCallExpression(node) &&
        callee.kind === ts.SyntaxKind.SuperKeyword &&
        importsAny('passport-jwt') &&
        (!!prop(asObject(args[0]), 'jwtFromRequest') || extendsPassportJwt(node));
      if (isPassportNew || isNestSuper) {
        const o = asObject(args[0]);
        // A key provider is usually a JWKS lookup, but some hand back the shared secret
        // (LibreChat: `done(null, selectTriggerJwtKey(req, process.env.JWT_SECRET))`).
        const provider = prop(o, 'secretOrKeyProvider');
        const providerText = provider ? (resolve(provider) ?? provider).getText(sf).replace(/secretOrKeyProvider/g, '') : '';
        const key: KeyKind = !provider ? keyKindOf(prop(o, 'secretOrKey'))
          : /jwks|passportJwtSecret|getSigningKey|public|\.pem|cert/i.test(providerText) || !/secret/i.test(providerText) ? 'jwks'
            : 'secret';
        push(node, 'passport-jwt', 'verify', 'passport-jwt Strategy', readAlgorithms(prop(o, 'algorithms'), args[0]), key);
        const extractor = prop(o, 'jwtFromRequest')?.getText(sf) ?? '';
        if (/cookie/i.test(extractor)) {
          cookies.push({ file, line: lineOf(node), action: 'read', name: '(jwtFromRequest)', text: extractor.slice(0, 80) });
        }
      }

      // express-jwt
      if (lib === 'express-jwt' && (fn === 'expressjwt' || fn === 'default') && ts.isCallExpression(node)) {
        const o = asObject(args[0]);
        push(node, lib, 'verify', 'express-jwt middleware', readAlgorithms(prop(o, 'algorithms'), args[0]), keyKindOf(prop(o, 'secret')));
      }

      // @nestjs/jwt module configuration
      if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(callee) &&
        ts.isIdentifier(callee.expression) &&
        bindings.get(callee.expression.text)?.library === '@nestjs/jwt' &&
        bindings.get(callee.expression.text)?.imported === 'JwtModule' &&
        /^register(Async)?$/.test(callee.name.text)
      ) {
        const o = findJwtModuleOptions(args[0]);
        const direct = asObject(args[0]);
        const emptyRegister = callee.name.text === 'register' && !!direct && direct.properties.length === 0;
        const verifyOpts = asObject(prop(o, 'verifyOptions'));
        const signOpts = asObject(prop(o, 'signOptions'));
        const keyExpr = prop(o, 'publicKey') ?? prop(o, 'privateKey') ?? prop(o, 'secret') ?? prop(o, 'secretOrPrivateKey');
        const key: KeyKind = prop(o, 'publicKey') || prop(o, 'privateKey') ? 'public-key' : prop(o, 'secret') ? 'secret' : keyKindOf(keyExpr);
        const algs = prop(verifyOpts, 'algorithms') ?? prop(signOpts, 'algorithm');
        push(
          node,
          '@nestjs/jwt',
          'config',
          `JwtModule.${callee.name.text}`,
          emptyRegister
            ? { kind: 'not-applicable' }
            : o
              ? readAlgorithms(algs)
              : { kind: 'unresolved', why: 'module options are built outside this call' },
          key,
        );
      }

      // @nestjs/jwt service calls: this.jwtService.verifyAsync(token, options?)
      if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(callee) &&
        /^(verify|verifyAsync|sign|signAsync)$/.test(callee.name.text) &&
        /jwt/i.test(callee.expression.getText(sf)) &&
        importsAny('@nestjs/jwt') &&
        !bound
      ) {
        const isVerify = callee.name.text.startsWith('verify');
        const o = asObject(args[1]);
        const explicit = isVerify ? prop(o, 'algorithms') : prop(o, 'algorithm');
        const keyExpr = prop(o, 'publicKey') ?? prop(o, 'privateKey') ?? prop(o, 'secret');
        push(
          node,
          '@nestjs/jwt',
          isVerify ? 'verify' : 'sign',
          `JwtService.${callee.name.text}`,
          explicit
            ? readAlgorithms(explicit)
            : prop(o, 'secret')
              ? { kind: 'absent' }
              : { kind: 'inherited', from: 'JwtModule configuration' },
          keyExpr ? (prop(o, 'secret') ? 'secret' : 'public-key') : 'unknown',
        );
      }

      // fast-jwt
      if (lib === 'fast-jwt' && (fn === 'createVerifier' || fn === 'createSigner')) {
        const o = asObject(args[0]);
        const isVerify = fn === 'createVerifier';
        push(
          node,
          lib,
          isVerify ? 'verify' : 'sign',
          `fast-jwt.${fn}`,
          readAlgorithms(prop(o, isVerify ? 'algorithms' : 'algorithm'), args[0], isVerify ? 'algorithms' : 'algorithm'),
          keyKindOf(prop(o, 'key')),
        );
      }

      // hono/jwt: verify(token, key, 'RS256' | { alg }), sign(payload, key, alg?), jwt({ secret, alg }). Without an
      // algorithm older versions take HS256 and newer ones refuse, so nothing but HS256 can be meant.
      if (lib === 'hono/jwt' && fn && ts.isCallExpression(node)) {
        const hs256 = (a: Algorithms): Algorithms => (a.kind === 'absent' ? { kind: 'literal', values: ['HS256'] } : a);
        const third = resolve(args[2]);
        const spread = args.some(ts.isSpreadElement);
        const none = !third || (ts.isIdentifier(third) && third.text === 'undefined');
        if (fn === 'verify') {
          push(node, lib, 'verify', 'hono/jwt verify', spread ? SPREAD : none ? hs256({ kind: 'absent' }) : asObject(third) ? hs256(readAlgorithms(prop(asObject(third), 'alg'), third, 'alg')) : readAlgorithms(third), keyOrSecret(args[1]));
        } else if (fn === 'sign') {
          // A JWK brings its own algorithm, whatever the third argument says.
          const key = keyOrSecret(args[1]);
          const text = args[1] && ts.isIdentifier(unwrap(args[1])) ? (memberTypes.get((unwrap(args[1]) as ts.Identifier).text) ?? []) : [];
          const plain = key === 'secret' || (text.length > 0 && text.every((t) => t === 'string'));
          push(node, lib, 'sign', 'hono/jwt sign', spread ? SPREAD : !none ? readAlgorithms(third) : plain ? hs256({ kind: 'absent' }) : { kind: 'unresolved', why: 'no algorithm given: HS256 for a string, the algorithm of the key for a JWK', source: 'key' }, key);
        } else if (fn === 'jwt') {
          const o = asObject(args[0]);
          push(node, lib, 'verify', 'hono/jwt middleware', hs256(readAlgorithms(prop(o, 'alg'), args[0], 'alg')), keyOrSecret(prop(o, 'secret')));
        } else if (fn === 'verifyWithJwks') {
          push(node, lib, 'verify', 'hono/jwt verifyWithJwks', readAlgorithms(prop(asObject(args[1]), 'allowedAlgorithms'), args[1], 'allowedAlgorithms'), 'jwks');
        }
      }
      if (lib === 'hono/jwk' && fn === 'jwk' && ts.isCallExpression(node)) {
        push(node, lib, 'verify', 'hono/jwk middleware', readAlgorithms(prop(asObject(args[0]), 'alg'), args[0], 'alg'), 'jwks');
      }

      // @fastify/jwt: app.register(fastifyJwt, { secret, sign: { algorithm }, verify: { algorithms } })
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(callee) && callee.name.text === 'register' && args[0]) {
        const plugin = fastifyJwtPlugin(args[0]);
        if (plugin) {
          plugin();
          let options = args[1] && unwrap(args[1]);
          if (options && ts.isArrowFunction(options) && !ts.isBlock(options.body)) options = unwrap(options.body);
          const o = asObject(options);
          const secret = prop(o, 'secret');
          const pair = asObject(secret);
          const key: KeyKind = pair ? (keyOrSecret(prop(pair, 'public')) === 'jwks' ? 'jwks' : 'public-key') : keyOrSecret(secret);
          const part = (name: string, option: string): Algorithms => {
            const given = prop(o, name);
            return given ? readOption(given, option) : readAlgorithms(undefined, options, name);
          };
          push(node, '@fastify/jwt', 'verify', '@fastify/jwt verify', part('verify', 'algorithms'), key);
          // With only a public key the plugin does not sign.
          if (!pair || prop(pair, 'private') || hasSpread(pair)) {
            const signs = part('sign', 'algorithm');
            push(node, '@fastify/jwt', 'sign', '@fastify/jwt sign', signs.kind === 'absent' && key === 'secret' ? { kind: 'literal', values: ['HS256'] } : signs, key);
          }
        }
      }
      // request.jwtVerify({ algorithms }), reply.jwtSign(payload, { sign: { algorithm } }), app.jwt.verify(token, { key }):
      // options of the call win over those of the plugin. Kept only in a project that uses the plugin.
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(callee) && !bound && !importsAny('@nestjs/jwt', 'hono/jwt')) {
        const name = callee.name.text;
        const on = callee.expression.getText(sf);
        const role = /^(?:jwtVerify|\w+JwtVerify)$/.test(name) || (name === 'verify' && /\.jwt(?:\.\w+)?$/.test(on)) ? 'verify'
          : /^(?:jwtSign|\w+JwtSign)$/.test(name) || (name === 'sign' && /\.jwt(?:\.\w+)?$/.test(on)) ? 'sign' : undefined;
        const given = role && args[name === 'verify' || role === 'sign' ? 1 : 0];
        const options = given && !ts.isFunctionLike(unwrap(given)) ? given : undefined;
        if (role && options) {
          const outer = asObject(options);
          const nested = prop(outer, role);
          const o = nested ? asObject(nested) : outer;
          const option = role === 'verify' ? 'algorithms' : 'algorithm';
          const read = readOption(nested ?? options, option);
          const key = prop(o, 'key');
          if (read.kind !== 'absent' || key) push(node, '@fastify/jwt', role, `${FASTIFY_CALL} ${name}`, read, keyOrSecret(key));
        }
      }

      // express-oauth2-jwt-bearer: auth({ issuerBaseURL, audience, tokenSigningAlg?, secret? })
      if (lib === 'express-oauth2-jwt-bearer' && fn === 'auth' && ts.isCallExpression(node)) {
        const o = asObject(args[0]);
        push(
          node,
          lib,
          'verify',
          'express-oauth2-jwt-bearer auth()',
          readAlgorithms(prop(o, 'tokenSigningAlg'), args[0], 'tokenSigningAlg'),
          prop(o, 'secret') ? 'secret' : 'jwks',
        );
      }

      // aws-jwt-verify
      if (lib === 'aws-jwt-verify' && ts.isPropertyAccessExpression(callee) && callee.name.text === 'create') {
        push(node, lib, 'verify', `aws-jwt-verify ${bound!.binding.imported}.create`, { kind: 'not-applicable' }, 'jwks');
      }

      // cookies: res.cookie(name, value), reply.setCookie(name, value), cookies().set(name, value)
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(callee)) {
        const method = callee.name.text;
        const receiver = callee.expression.getText(sf);
        const isSet =
          method === 'cookie' || method === 'setCookie' || (method === 'set' && /cookies?/i.test(receiver));
        if (isSet && args.length >= 2) {
          const nameNode = resolve(args[0]);
          const name = nameNode && ts.isStringLiteral(nameNode) ? nameNode.text : args[0]!.getText(sf);
          const value = args[1]!.getText(sf);
          if ((TOKEN_NAME.test(name) || TOKEN_NAME.test(value)) && !NOT_TOKEN.test(name)) {
            cookies.push({ file, line: lineOf(node), action: 'set', name, text: value.slice(0, 80) });
          }
        }
      }
    }

    // cookies read: req.cookies.<name> / req.cookies['<name>']
    if (
      (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) &&
      /\.(cookies|signedCookies)$/.test(node.expression.getText(sf))
    ) {
      const name = ts.isPropertyAccessExpression(node)
        ? node.name.text
        : ts.isStringLiteral(node.argumentExpression)
          ? node.argumentExpression.text
          : node.argumentExpression.getText(sf);
      if (TOKEN_NAME.test(name) && !NOT_TOKEN.test(name)) {
        cookies.push({ file, line: lineOf(node), action: 'read', name, text: node.getText(sf).slice(0, 80) });
      }
    }

    ts.forEachChild(node, visit);
  };

  function findJwtModuleOptions(arg: ts.Expression | undefined): ts.ObjectLiteralExpression | undefined {
    const direct = asObject(arg);
    const keys = ['secret', 'publicKey', 'privateKey', 'secretOrPrivateKey', 'signOptions', 'verifyOptions'];
    if (direct && keys.some((k) => prop(direct, k))) return direct;
    // registerAsync: look inside useFactory for the returned object.
    let found: ts.ObjectLiteralExpression | undefined;
    const search = (n: ts.Node) => {
      if (found) return;
      if (ts.isObjectLiteralExpression(n) && n !== direct && keys.some((k) => prop(n, k))) {
        found = n;
        return;
      }
      ts.forEachChild(n, search);
    };
    if (arg) search(arg);
    return found;
  }

  visit(sf);

  // ---- pass 3: library functions referred to but not read as a call ----
  const unread: UnreadUse[] = [];
  const joseSigns = sites.some((s) => s.library === 'jose' && s.role === 'sign');
  const inType = (n: ts.Node) => {
    for (let p = n.parent; p && !ts.isStatement(p); p = p.parent) if (ts.isTypeNode(p)) return true;
    return false;
  };
  const scan = (n: ts.Node) => {
    if (ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) return;
    if (ts.isIdentifier(n) && bindings.has(n.text)) {
      const b = bindings.get(n.text)!;
      const p = n.parent;
      const isName =
        (ts.isPropertyAccessExpression(p) && p.name === n) ||
        ((ts.isVariableDeclaration(p) || ts.isBindingElement(p) || ts.isParameter(p) || ts.isFunctionDeclaration(p) || ts.isPropertyAssignment(p) || ts.isMethodDeclaration(p) || ts.isPropertyDeclaration(p) || ts.isPropertySignature(p) || ts.isMethodSignature(p)) && (p as { name?: ts.Node }).name === n) ||
        (ts.isBindingElement(p) && p.propertyName === n) ||
        ts.isQualifiedName(p) ||
        // `const jwt = await createToken(); jwt.token` beside `import { jwt } from 'hono/jwt'`: another name.
        (!/^(default|\*)$/.test(b.imported) && ts.isPropertyAccessExpression(p) && p.expression === n && !/^(bind|call|apply)$/.test(p.name.text));
      const significant = SIGNIFICANT[b.library];
      if (significant && !isName && !inType(n)) {
        let ref: ts.Expression = n;
        let fn = b.imported;
        if (fn === 'default' || fn === '*') {
          let up: ts.Node = p;
          let at: ts.Node = n;
          while (ts.isParenthesizedExpression(up) || ts.isAsExpression(up) || ts.isNonNullExpression(up) || (ts.isPropertyAccessExpression(up) && up.expression === at && up.name.text === 'default')) [at, up] = [up, up.parent];
          const member = (ts.isPropertyAccessExpression(up) || ts.isElementAccessExpression(up)) && up.expression === at ? memberOf(up) : undefined;
          if (member) {
            ref = up as ts.Expression;
            fn = member;
          } else if (ts.isVariableDeclaration(up) && ts.isObjectBindingPattern(up.name)) {
            fn = ''; // const { verify } = jwt: the names are followed
          } else if (
            (ts.isCallExpression(p) || ts.isNewExpression(p)) && p.expression !== n &&
            ts.isPropertyAccessExpression(p.expression) && /^(bind|call|apply)$/.test(p.expression.name.text)
          ) {
            fn = ''; // jwt.sign.bind(jwt): the receiver, not a use of its own
          } else if (ts.isTypeOfExpression(p) || ts.isExpressionStatement(p) || ts.isIfStatement(p) || ts.isPrefixUnaryExpression(p) || (ts.isBinaryExpression(p) && (p.left === n || /^[!=]==?$/.test(p.operatorToken.getText(sf))))) {
            fn = ''; // a test for the library, or an assignment to the name
          } else {
            fn = '*'; // the module object itself goes somewhere else
          }
        }
        let at: ts.Node = ref;
        while (ts.isParenthesizedExpression(at.parent) || ts.isAsExpression(at.parent) || ts.isNonNullExpression(at.parent)) at = at.parent;
        const isClass = /^[A-Z]/.test(fn);
        if ((fn === '*' || significant.test(fn)) && !consumed.has(ref) && !consumed.has(unwrap(at as ts.Expression)) && !(isClass && b.library === 'jose' && joseSigns)) {
          const q = at.parent;
          const how: UnreadUse['how'] =
            ts.isPropertyAssignment(q) || ts.isShorthandPropertyAssignment(q) || ts.isArrayLiteralExpression(q) || ts.isExportAssignment(q) ? 'handed-out'
              : (ts.isCallExpression(q) || ts.isNewExpression(q)) && q.expression !== at ? 'passed'
                : ts.isVariableDeclaration(q) || ts.isPropertyDeclaration(q) || ts.isParameter(q) || (ts.isBinaryExpression(q) && q.right === at) ? 'stored'
                  : 'other';
          unread.push({ file, line: lineOf(at), library: b.library, fn, how, text: q.getText(sf).replace(/\s+/g, ' ').slice(0, 100) });
        }
      }
    }
    ts.forEachChild(n, scan);
  };
  scan(sf);
  // A library that is loaded in a way none of the above follows.
  for (const { call, library } of loads) {
    const significant = SIGNIFICANT[library];
    if (!significant || accounted.has(call)) continue;
    let at: ts.Node = call;
    let fn = '*';
    while (ts.isParenthesizedExpression(at.parent) || ts.isAsExpression(at.parent) || ts.isAwaitExpression(at.parent) || ts.isNonNullExpression(at.parent)) at = at.parent;
    if (ts.isPropertyAccessExpression(at.parent) && at.parent.expression === at && !/^(default|then|catch|finally)$/.test(at.parent.name.text)) fn = at.parent.name.text;
    if (ts.isExpressionStatement(at.parent) || (fn !== '*' && !significant.test(fn))) continue;
    unread.push({ file, line: lineOf(call), library, fn, how: 'other', text: at.parent.getText(sf).replace(/\s+/g, ' ').slice(0, 100) });
  }
  handWritten();
  return { libraries, valueImports, unlisted, sites, cookies, unread };

  // ---- JWS written by hand with node:crypto or WebCrypto ----
  // Wiki.js signs `{ alg: 'RS256', typ: 'JWT' }` with crypto.sign and checks `header.alg !== 'RS256'`
  // before crypto.verify; LibreChat signs GitHub App and Google assertions with createSign;
  // pangolin picks the digest in `switch (alg) { case 'RS256': ... }`; langfuse parses the header
  // with `z.object({ alg: z.literal('ES256') })`. No library is involved, so only the header object
  // and the alg check show what is used. A file that takes a token apart, reads its `alg` and
  // verifies, without a check that can be read, is reported as unreadable, not passed over. So is one
  // that never looks at `alg` (nango's Pub/Sub check), unless its digest names the algorithm.
  function handWritten() {
    const cryptoNames = new Map<string, string>(); // local name -> crypto export ('*' for the module)
    for (const st of sf.statements) {
      if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier) && /^(node:)?crypto$/.test(st.moduleSpecifier.text)) {
        const c = st.importClause;
        if (c?.name) cryptoNames.set(c.name.text, '*');
        if (c?.namedBindings && ts.isNamespaceImport(c.namedBindings)) cryptoNames.set(c.namedBindings.name.text, '*');
        if (c?.namedBindings && ts.isNamedImports(c.namedBindings)) {
          for (const e of c.namedBindings.elements) cryptoNames.set(e.name.text, (e.propertyName ?? e.name).text);
        }
      }
    }
    // const crypto = require('crypto'); const { createVerify } = require('node:crypto')
    const required = (n: ts.Node): void => {
      if (ts.isVariableDeclaration(n) && n.initializer && /^(node:)?crypto$/.test(requireTarget(unwrap(n.initializer)) ?? '')) {
        if (ts.isIdentifier(n.name)) cryptoNames.set(n.name.text, '*');
        else if (ts.isObjectBindingPattern(n.name)) for (const e of n.name.elements) if (ts.isIdentifier(e.name)) cryptoNames.set(e.name.text, (e.propertyName ?? e.name).getText(sf));
      }
      n.forEachChild(required);
    };
    if (/\b(?:require|import)\s?\(\s?['"](?:node:)?crypto['"]/.test(text)) required(sf);
    // Signature code outside node:crypto: p256.verify, nacl.sign.detached.verify, publicKey.verify.
    const otherCrypto = SIGNATURE_PACKAGE.test(text);
    const SIGN = /^(sign|createSign|createHmac)$/;
    const VERIFY = /^(verify|createVerify|timingSafeEqual)$/;
    let signs = false;
    let verifies = false;
    let hmacOnly = true;
    const publicVerifies: ts.CallExpression[] = [];
    const hmacDigests = new Set<string>(); // 'HS256' for createHmac('sha256', ...), '' when not a literal
    const digestOf = (n: ts.CallExpression) => (n.arguments[0] && ts.isStringLiteralLike(n.arguments[0]) ? n.arguments[0].text : '');
    const keyObjects = new Set<string>(); // expressions whose .kty or .crv is read: JWKs, whose `alg` is not a header's
    const takesApart: ts.Node[] = []; // functions with `const [header, payload, signature] = token.split('.')` or the like
    const signsElsewhere = SIGNS_ELSEWHERE.test(text); // the key may be in a KMS
    let splits: ts.Node | undefined; // token.split('.')
    let readsAlg = false; // header.alg, or const { alg } = header
    const algNames = new Set<string>(); // locals taken from it by destructuring
    /** jwtHeaderAlg(token): a function of the project that hands back the header's alg. */
    const isHeaderAlgCall = (n: ts.Node) =>
      ts.isCallExpression(n) && ts.isIdentifier(n.expression) && /header/i.test(n.expression.text) && /alg/i.test(n.expression.text);
    const calls = (n: ts.Node): void => {
      if (ts.isCallExpression(n)) {
        const c = n.expression;
        let name: string | undefined;
        if (ts.isIdentifier(c)) name = cryptoNames.get(c.text);
        else if (ts.isPropertyAccessExpression(c)) {
          const on = c.expression.getText(sf);
          // crypto.sign, nodeCrypto.createSign, crypto.subtle.sign, (await import('crypto')).sign
          if (cryptoNames.get(on) === '*' || /(^|\.)crypto$|subtle$|import\(['"](node:)?crypto['"]\)/i.test(on)) name = c.name.text;
        }
        const called = ts.isIdentifier(c) ? c.text : ts.isPropertyAccessExpression(c) ? c.name.text : '';
        if (!name && otherCrypto && /^verify/.test(called) && !bindings.has(called)) {
          verifies = true;
          publicVerifies.push(n);
        }
        if (name && SIGN.test(name)) {
          signs = true;
          if (name !== 'createHmac') hmacOnly = false;
          else hmacDigests.add(/^sha-?(256|384|512)$/i.exec(digestOf(n))?.[1] ?? '');
        }
        if (name && VERIFY.test(name)) {
          verifies = true;
          // subtle.verify('HMAC', ...) checks a shared secret, a webhook's as a rule.
          const hmac = /subtle$/.test((c as ts.PropertyAccessExpression).expression?.getText(sf) ?? '') && !!n.arguments[0] && /^(?:['"`]HMAC['"`]$|\{[^}]*['"`]HMAC['"`])/i.test((resolve(n.arguments[0]) ?? n.arguments[0]).getText(sf));
          if (name !== 'timingSafeEqual' && !hmac) publicVerifies.push(n);
        }
        if (ts.isPropertyAccessExpression(c) && c.name.text === 'split' && n.arguments[0] && ((ts.isStringLiteralLike(n.arguments[0]) && n.arguments[0].text === '.') || n.arguments[0].getText(sf) === '/\\./')) {
          splits ??= n;
          let up = n.parent;
          while (ts.isParenthesizedExpression(up) || ts.isAsExpression(up)) up = up.parent;
          const into = ts.isVariableDeclaration(up) ? up.name : undefined;
          const three =
            (into && ts.isArrayBindingPattern(into) && into.elements.length === 3) ||
            (into && ts.isIdentifier(into) && new RegExp(`\\b${into.text}(?:!|\\?\\.)?\\[2\\]`).test(enclosing(n).getText(sf)));
          if (three || TOKENISH.test(c.expression.getText(sf))) takesApart.push(enclosing(n));
        }
        if (ts.isPropertyAccessExpression(c) && c.name.text === 'lastIndexOf' && n.arguments[0] && ts.isStringLiteralLike(n.arguments[0]) && n.arguments[0].text === '.' && TOKENISH.test(c.expression.getText(sf))) takesApart.push(enclosing(n));
        // /^(.+)\.([\w-]+)$/.exec(token), token.match(/^(.+)\.(.+)$/)
        if (ts.isPropertyAccessExpression(c) && /^(exec|match)$/.test(c.name.text) && n.arguments[0]) {
          const [pattern, on] = c.name.text === 'exec' ? [c.expression, n.arguments[0]] : [n.arguments[0], c.expression];
          const p = resolve(pattern) ?? pattern;
          if (ts.isRegularExpressionLiteral(p) && p.text.includes('\\.') && TOKENISH.test(on.getText(sf))) takesApart.push(enclosing(n));
        }
        if (isHeaderAlgCall(n)) readsAlg = true;
      }
      if (ts.isPropertyAccessExpression(n) && n.name.text === 'alg') readsAlg = true;
      if (ts.isPropertyAccessExpression(n) && /^(kty|crv)$/.test(n.name.text)) keyObjects.add(n.expression.getText(sf));
      if (ts.isElementAccessExpression(n) && ts.isStringLiteral(n.argumentExpression) && /^(kty|crv)$/.test(n.argumentExpression.text)) keyObjects.add(n.expression.getText(sf));
      if (ts.isBindingElement(n) && (n.propertyName ?? n.name).getText(sf) === 'alg') {
        readsAlg = true;
        algNames.add(n.name.getText(sf));
      }
      n.forEachChild(calls);
    };
    calls(sf);
    if (!signs && !verifies && !signsElsewhere) return;
    const taken = new Set(sites.map((s) => s.line));
    const JWS = JWS_NAME;
    const HEADER_KEYS = /^(alg|typ|kid|cty|crit|jku|jwk|x5u|x5c|x5t|x5t#S256|b64)$/;
    const keyFor = (a: Algorithms): KeyKind =>
      a.kind === 'literal' && a.values.every((v) => v.startsWith('HS')) ? 'secret'
        : a.kind === 'literal' ? 'public-key'
          : hmacOnly ? 'secret' : 'unknown';
    /** `z.literal('ES256')`, `z.enum(['RS256', 'ES256'])`: the values a header schema lets through. */
    const schemaValues = (e: ts.Expression): string[] | undefined => {
      const u = unwrap(e);
      if (!ts.isCallExpression(u) || !ts.isPropertyAccessExpression(u.expression) || !/^(literal|enum|picklist)$/.test(u.expression.name.text)) return undefined;
      const list = readAlgorithms(u.arguments[0]);
      return list.kind === 'literal' && list.values.length && list.values.every((v) => JWS.test(v)) ? list.values : undefined;
    };
    /** Whether the function around a node signs and does not verify: its algorithms are not a verifier's. */
    const signers = new Map<ts.Node, boolean>();
    const signsOnly = (n: ts.Node) => {
      const fn = enclosing(n);
      if (!signers.has(fn)) {
        const body = fn.getText(sf);
        signers.set(fn, /\b(createSign|sign)\(/.test(body) && !/\b(createVerify|verify)\(/.test(body));
      }
      return signers.get(fn)!;
    };
    const checks = new Map<ts.Node, { first: ts.Node; values: string[] }>(); // enclosing function -> alg literals checked
    // Beside a library's signer, only in a function that signs: Ghost writes the header it expects into an error text.
    const librarySigns = sites.some((s) => s.role === 'sign');
    const stringified = (n: ts.Node) => {
      if (!ts.isCallExpression(n.parent) || n.parent.expression.getText(sf) !== 'JSON.stringify') return false;
      const fn = enclosing(n);
      return !librarySigns || (fn !== sf && SIGNS_ELSEWHERE.test(fn.getText(sf)));
    };
    /** `{ algorithm: 'PS256', header: { alg: 'PS256' } }`: options of a library call, which is a site of its own. */
    const inOptions = (n: ts.Node) =>
      ts.isPropertyAssignment(n.parent) && propName(n.parent.name) === 'header' && !!prop(n.parent.parent, 'algorithm');
    const look = (n: ts.Node): void => {
      // A header object: has `alg`, and either says typ JWT or holds only header members with a JWS name.
      if (ts.isObjectLiteralExpression(n) && (signs || (signsElsewhere && stringified(n))) && !inOptions(n)) {
        const alg = n.properties.find((p) => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && p.name && propName(p.name as ts.PropertyName) === 'alg');
        if (alg && !taken.has(lineOf(n))) {
          const value = ts.isPropertyAssignment(alg) ? alg.initializer : (alg as ts.ShorthandPropertyAssignment).name;
          const typ = n.properties.find((p) => ts.isPropertyAssignment(p) && propName(p.name) === 'typ') as ts.PropertyAssignment | undefined;
          if (schemaValues(value)) return n.forEachChild(look); // a schema checks a header, it does not make one
          let algorithms = readAlgorithms(value);
          // createHmac('sha256') makes an HMAC whatever name goes into the header.
          if (algorithms.kind === 'unresolved' && hmacOnly && !signsElsewhere && !libraries.size && hmacDigests.size && !hmacDigests.has('')) {
            algorithms = { kind: 'literal', values: [...hmacDigests].map((d) => `HS${d}`) };
          }
          const jwtTyp = !!typ && /jwt/i.test(typ.initializer.getText(sf));
          const headerOnly = n.properties.every((p) => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && HEADER_KEYS.test(propName(p.name as ts.PropertyName) ?? ''));
          const jwsName = algorithms.kind === 'literal' && algorithms.values.every((v) => JWS.test(v));
          if ((jwtTyp && (jwsName || algorithms.kind === 'unresolved')) || (headerOnly && jwsName)) {
            push(n, 'node:crypto', 'sign', 'node:crypto (hand-written JWS)', algorithms, keyFor(algorithms));
            taken.add(lineOf(n));
          }
        }
      }
      // An algorithm check before verifying: `header.alg !== 'RS256'`, `['RS256'].includes(header.alg)`.
      if (verifies) {
        const isAlg = (e: ts.Expression) => {
          // `const algorithm = header.alg` is followed too.
          const u = unwrap(e);
          if (ts.isIdentifier(u) && algNames.has(u.text)) return true;
          return ofAlg(u) || (ts.isIdentifier(u) && !!resolve(u) && ofAlg(resolve(u)!));
        };
        const ofAlg = (u: ts.Expression) => {
          if (isHeaderAlgCall(u)) return true;
          if (!splits && (ts.isPropertyAccessExpression(u) || ts.isElementAccessExpression(u)) && keyObjects.has(u.expression.getText(sf))) return false;
          return (ts.isPropertyAccessExpression(u) && u.name.text === 'alg') || (ts.isElementAccessExpression(u) && ts.isStringLiteral(u.argumentExpression) && u.argumentExpression.text === 'alg');
        };
        let found: string[] = [];
        if (ts.isBinaryExpression(n) && /^(===|!==|==|!=)$/.test(n.operatorToken.getText(sf))) {
          const other = isAlg(n.left) ? n.right : isAlg(n.right) ? n.left : undefined;
          const r = other && resolve(other);
          if (r && (ts.isStringLiteral(r) || ts.isNoSubstitutionTemplateLiteral(r)) && JWS.test(r.text)) found = [r.text];
          else if (r && globalOf(r)) found = globalOf(r)!.filter((v) => JWS.test(v));
        }
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === 'includes' && n.arguments[0] && isAlg(n.arguments[0])) {
          const list = readAlgorithms(n.expression.expression);
          if (list.kind === 'literal' && list.values.every((v) => JWS.test(v))) found = list.values;
        }
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === 'test' && n.arguments[0] && isAlg(n.arguments[0])) {
          found = patternNames(unwrap(n.expression.expression)) ?? found;
        }
        if (ts.isPropertyAssignment(n) && propName(n.name) === 'alg') found = schemaValues(n.initializer) ?? found;
        // The digest picked by algorithm name: a switch over the names, or a table keyed by them.
        if (readsAlg && splits) {
          const names = ts.isSwitchStatement(n)
            ? n.caseBlock.clauses.flatMap((c) => (ts.isCaseClause(c) ? [resolve(c.expression)] : [])).map((c) => (c && ts.isStringLiteral(c) ? c.text : ''))
            : ts.isObjectLiteralExpression(n) ? n.properties.map((p) => (ts.isPropertyAssignment(p) && propName(p.name)) || '') : [];
          if (names.length && names.every((v) => JWS.test(v)) && !signsOnly(n)) found = names;
        }
        if (found.length) {
          const fn = enclosing(n);
          const seen = checks.get(fn);
          if (seen) seen.values.push(...found.filter((v) => !seen.values.includes(v)));
          else checks.set(fn, { first: n, values: [...found] });
        }
      }
      n.forEachChild(look);
    };
    look(sf);
    // A check of `alg` in front of jwt.verify(..., { algorithms: ['RS256'] }) is not a second verifier.
    const read = sites.filter((s) => s.role === 'verify' && s.library !== 'node:crypto');
    const byLibrary = (fn: ts.Node, values: string[]) => {
      const [from, to] = [lineOf(fn), sf.getLineAndCharacterOfPosition(fn.end).line + 1];
      const listed = read.flatMap((s) => (s.line >= from && s.line <= to && s.algorithms.kind === 'literal' ? s.algorithms.values : []));
      return values.every((v) => listed.includes(v)) && !publicVerifies.some((v) => v.pos >= fn.pos && v.end <= fn.end);
    };
    for (const [fn, { first, values }] of checks) {
      if (taken.has(lineOf(first)) || byLibrary(fn, values)) continue;
      const algorithms: Algorithms = { kind: 'literal', values };
      push(first, 'node:crypto', 'verify', 'node:crypto (hand-written JWS)', algorithms, keyFor(algorithms));
    }
    if (!publicVerifies.length || sites.some((s) => s.role === 'verify' && s.library === 'node:crypto')) return;
    // The token is taken apart where the signature is checked, or the file speaks of JWTs.
    const aToken =
      takesApart.some((fn) => publicVerifies.some((v) => v.pos >= fn.pos && v.end <= fn.end)) ||
      (takesApart.length > 0 && /\bjw[ts]\b/i.test(text)) || /\bsigning_?input\b/i.test(text);
    if (!readsAlg && aToken) {
      const named = publicVerifies.map((v) => {
        const digest = /^(RSA-)?SHA-?(256|384|512)$/i.exec(digestOf(v));
        if (digest?.[1]) return `RS${digest[2]}`;
        // crypto.verify('sha256', data, { key, padding: RSA_PKCS1_PADDING }, signature)
        const padding = digest && /\bRSA_PKCS1_(PSS_)?PADDING\b/.exec(v.getText(sf));
        if (padding) return `${padding[1] ? 'PS' : 'RS'}${digest[2]}`;
        // crypto.subtle.verify('Ed25519', key, signature, data)
        const first = v.arguments[0] && (resolve(v.arguments[0]) ?? v.arguments[0]).getText(sf);
        if (first && /^(?:['"`]|\{\s*name:\s*['"`])Ed25519['"`]/.test(first)) return 'EdDSA';
        const curve = first && /^\{(?=[^}]*['"`]ECDSA['"`])[^}]*['"`]SHA-(256|384|512)['"`]/.exec(first);
        return curve ? `ES${curve[1]}` : undefined;
      });
      const algorithms: Algorithms = named.every((x) => x !== undefined)
        ? { kind: 'literal', values: [...new Set(named)] }
        : { kind: 'unresolved', why: "a token is taken apart and verified by hand, and its header's alg is not checked" };
      push(publicVerifies[0]!, 'node:crypto', 'verify', 'node:crypto (hand-written JWS)', algorithms, algorithms.kind === 'literal' ? 'public-key' : 'unknown');
    }
    if (readsAlg && !read.length && (splits || aToken)) {
      push(splits ?? publicVerifies[0]!, 'node:crypto', 'verify', 'node:crypto (hand-written JWS)', { kind: 'unresolved', why: "the token header's alg is read, but no list of accepted algorithms could be found" }, 'unknown');
    }
  }
}
