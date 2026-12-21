// A small JSON Schema validator for the schemas in schema/: the subset they use, nothing more.
// The project files are checked against the same schema files that ship with the package, so the
// documented format and the one enforced cannot drift apart.
import { readFileSync } from 'node:fs';

export interface Schema {
  $schema?: string;
  $id?: string;
  $ref?: string;
  $defs?: Record<string, Schema>;
  title?: string;
  description?: string;
  type?: SchemaType | SchemaType[];
  properties?: Record<string, Schema>;
  required?: string[];
  additionalProperties?: boolean | Schema;
  items?: Schema;
  enum?: unknown[];
  const?: unknown;
  oneOf?: Schema[];
  minItems?: number;
  minLength?: number;
  minimum?: number;
  pattern?: string;
  examples?: unknown[];
  default?: unknown;
}
type SchemaType = 'object' | 'array' | 'string' | 'integer' | 'number' | 'boolean' | 'null';

const typeOf = (v: unknown): SchemaType =>
  v === null ? 'null' : Array.isArray(v) ? 'array' : Number.isInteger(v) ? 'integer' : (typeof v as SchemaType);
const fits = (v: unknown, t: SchemaType) => typeOf(v) === t || (t === 'number' && typeOf(v) === 'integer');
const show = (v: unknown) => (typeof v === 'string' ? JSON.stringify(v) : typeOf(v) === 'object' ? 'an object' : typeOf(v) === 'array' ? 'a list' : String(v));
const hint = (s: Schema) => (s.description ? ` (${s.description.replace(/\.$/, '')})` : '');

/** Every way `value` breaks `schema`, as "path: what is wrong". Empty when it fits. */
export function validate(value: unknown, schema: Schema, root: Schema = schema, path = ''): string[] {
  if (schema.$ref) {
    const name = /^#\/\$defs\/(.+)$/.exec(schema.$ref)?.[1];
    const target = name ? root.$defs?.[name] : undefined;
    if (!target) throw new Error(`unsupported $ref ${schema.$ref}`);
    return validate(value, { ...target, description: schema.description ?? target.description }, root, path);
  }
  const at = path || '(top level)';
  if (schema.oneOf) {
    const fitting = schema.oneOf.filter((s) => validate(value, s, root, path).length === 0);
    if (fitting.length === 1) return [];
    // Explain against the branch the value meant to be: the one whose `kind`-like const matches, if any.
    const meant = schema.oneOf.find((s) => Object.entries(s.properties ?? {}).some(([k, p]) => p.const !== undefined && (value as Record<string, unknown> | null)?.[k] === p.const));
    if (meant) return validate(value, meant, root, path);
    return [`${at}: does not match any of the allowed forms${hint(schema)}`];
  }
  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => fits(value, t))) return [`${at}: must be ${types.map((t) => (t === 'array' ? 'a list' : t === 'object' ? 'an object' : `a ${t}`)).join(' or ')}, not ${show(value)}${hint(schema)}`];
  }
  if (schema.const !== undefined && value !== schema.const) return [`${at}: must be ${show(schema.const)}`];
  if (schema.enum && !schema.enum.includes(value)) return [`${at}: ${show(value)} is not one of ${schema.enum.map(show).join(', ')}`];
  const errors: string[] = [];
  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) errors.push(`${at}: must not be empty${hint(schema)}`);
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) errors.push(`${at}: ${show(value)} is not allowed${hint(schema)}`);
  }
  if (typeof value === 'number' && schema.minimum !== undefined && value < schema.minimum) errors.push(`${at}: must be at least ${schema.minimum}`);
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) errors.push(`${at}: needs at least ${schema.minItems} entr${schema.minItems === 1 ? 'y' : 'ies'}${hint(schema)}`);
    if (schema.items) value.forEach((v, i) => errors.push(...validate(v, schema.items!, root, `${path}[${i}]`)));
  }
  if (typeOf(value) === 'object') {
    const obj = value as Record<string, unknown>;
    const props = schema.properties ?? {};
    for (const k of schema.required ?? []) {
      if (!(k in obj)) errors.push(`${at}: "${k}" is missing${hint(props[k] ?? {})}`);
    }
    for (const [k, v] of Object.entries(obj)) {
      const sub = props[k];
      const child = path ? `${path}.${k}` : k;
      if (sub) errors.push(...validate(v, sub, root, child));
      else if (schema.additionalProperties === false) {
        errors.push(`${at}: unknown key "${k}"${Object.keys(props).length ? `; allowed: ${Object.keys(props).join(', ')}` : ''}`);
      } else if (typeof schema.additionalProperties === 'object') errors.push(...validate(v, schema.additionalProperties, root, child));
    }
  }
  return errors;
}

const cache = new Map<string, Schema>();
/** A schema shipped in schema/, found next to the sources or the built files. */
export function loadSchema(name: string): Schema {
  let s = cache.get(name);
  if (!s) {
    // src/schema.ts and dist/schema.js both sit one level below the package root.
    s = JSON.parse(readFileSync(new URL(`../schema/${name}`, import.meta.url), 'utf8')) as Schema;
    cache.set(name, s);
  }
  return s;
}
