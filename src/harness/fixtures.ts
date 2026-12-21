// Test fixtures: keys, JWKS variants and signed tokens.
// Tokens are signed with node:crypto directly so that fixture generation does
// not depend on any of the libraries under test.
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';

export const ISSUER = 'https://issuer.test';
export const AUDIENCE = 'api://harness';

export type TokenAlg = 'RS256' | 'ML-DSA-65';

interface KeyEntry {
  kid: string;
  alg: TokenAlg;
  privateKey: KeyObject;
  jwk: Record<string, unknown>;
}

function makeKey(kid: string, alg: TokenAlg): KeyEntry {
  const pair =
    alg === 'RS256'
      ? generateKeyPairSync('rsa', { modulusLength: 2048 })
      : generateKeyPairSync('ml-dsa-65');
  const exported = pair.publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
  return {
    kid,
    alg,
    privateKey: pair.privateKey,
    jwk: { ...exported, kid, alg, use: 'sig' },
  };
}

export interface Fixtures {
  keys: Record<TokenAlg, KeyEntry>;
  jwks: Record<JwksVariant, { keys: Record<string, unknown>[] }>;
}

export type JwksVariant =
  | 'classical-only'
  | 'mixed-akp-last'
  | 'mixed-akp-first'
  | 'mixed-akp-no-alg'
  | 'mixed-unknown-kty'
  | 'pq-only';

export function buildFixtures(): Fixtures {
  const rsa = makeKey('rsa-2026', 'RS256');
  const mldsa = makeKey('mldsa65-2027', 'ML-DSA-65');

  // RFC 9964 requires "alg" on AKP keys; this variant is deliberately malformed
  // to see whether one bad entry takes down verification of the good ones.
  const { alg: _dropped, ...akpNoAlg } = mldsa.jwk;

  // A key type no current library knows. A crypto-agile verifier must skip it.
  const unknownKty = { kty: 'FUTURE', kid: 'future-1', alg: 'FUTURE-ALG', use: 'sig', pub: 'AAAA' };

  return {
    keys: { RS256: rsa, 'ML-DSA-65': mldsa },
    jwks: {
      'classical-only': { keys: [rsa.jwk] },
      'mixed-akp-last': { keys: [rsa.jwk, mldsa.jwk] },
      'mixed-akp-first': { keys: [mldsa.jwk, rsa.jwk] },
      'mixed-akp-no-alg': { keys: [rsa.jwk, akpNoAlg] },
      'mixed-unknown-kty': { keys: [unknownKty, rsa.jwk] },
      'pq-only': { keys: [mldsa.jwk] },
    },
  };
}

const b64u = (input: Buffer | string) => Buffer.from(input).toString('base64url');

export function signToken(fx: Fixtures, alg: TokenAlg, withKid: boolean): string {
  const key = fx.keys[alg];
  const now = Math.floor(Date.now() / 1000);
  const header: Record<string, unknown> = { alg, typ: 'JWT' };
  if (withKid) header.kid = key.kid;
  const payload = { iss: ISSUER, aud: AUDIENCE, sub: 'user-1', iat: now, exp: now + 86400 };
  const signingInput = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  const signature =
    alg === 'RS256'
      ? sign('sha256', Buffer.from(signingInput), key.privateKey)
      : sign(null, Buffer.from(signingInput), key.privateKey);
  return `${signingInput}.${b64u(signature)}`;
}
