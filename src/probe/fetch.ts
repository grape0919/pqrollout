// Fetch an issuer's discovery document and JWKS. Two unauthenticated GETs.
import { assess, type Jwk, type ProbeResult } from './assess.ts';

export interface Probe extends ProbeResult {
  url: string;
  discovery?: string;
  jwksUrl: string;
  advertised?: string[];
  jwksBytes: number;
  jwksMaxAge?: number;
}

async function get(u: string) {
  const res = await fetch(u, { headers: { accept: 'application/json' }, redirect: 'follow', signal: AbortSignal.timeout(15000) });
  if (!res.ok) throw new Error(`${u} answered ${res.status}`);
  const text = await res.text();
  const maxAge = /max-age=(\d+)/.exec(res.headers.get('cache-control') ?? '')?.[1];
  return { json: JSON.parse(text) as Record<string, unknown>, bytes: Buffer.byteLength(text), maxAge: maxAge ? Number(maxAge) : undefined };
}

export async function probe(url: string, target: string, jwksOnly = false): Promise<Probe> {
  let advertised: string[] | undefined;
  let jwksUrl = url;
  let discovery: string | undefined;
  if (!jwksOnly) {
    const baseUrl = url.replace(/\/+$/, '');
    const candidates = /\.well-known\//.test(baseUrl)
      ? [baseUrl]
      : [`${baseUrl}/.well-known/openid-configuration`, `${baseUrl}/.well-known/oauth-authorization-server`];
    let meta: Record<string, unknown> | undefined;
    const errors: string[] = [];
    for (const c of candidates) {
      try {
        meta = (await get(c)).json;
        discovery = c;
        break;
      } catch (e) {
        errors.push((e as Error).message);
      }
    }
    if (!meta) throw new Error(`No discovery document: ${errors.join('; ')}`);
    if (typeof meta.jwks_uri !== 'string') throw new Error(`${discovery} has no jwks_uri`);
    jwksUrl = meta.jwks_uri;
    advertised = Array.isArray(meta.id_token_signing_alg_values_supported) ? (meta.id_token_signing_alg_values_supported as string[]) : undefined;
  }
  const jwks = await get(jwksUrl);
  if (!Array.isArray(jwks.json.keys)) throw new Error(`${jwksUrl} is not a JWKS (no "keys" array)`);
  const result = assess({ target, advertised, keys: jwks.json.keys as Jwk[], jwksMaxAge: jwks.maxAge, jwksBytes: jwks.bytes });
  return { url, discovery, jwksUrl, advertised, jwksBytes: jwks.bytes, jwksMaxAge: jwks.maxAge, ...result };
}
