// What a running issuer publishes: its discovery document and its JWKS.
// Pure functions, so they can be tested without a network.
import { classifyAlg } from '../detect/capabilities.ts';

export interface Jwk {
  kty?: string;
  kid?: string;
  alg?: string;
  use?: string;
  crv?: string;
  [k: string]: unknown;
}

export interface ProbeInput {
  target: string;
  /** id_token_signing_alg_values_supported, or undefined when there is no discovery document. */
  advertised?: string[];
  keys: Jwk[];
  /** Cache lifetime of the JWKS response in seconds, when the server states one. */
  jwksMaxAge?: number;
  jwksBytes?: number;
}

export interface ProbeFinding {
  level: 'problem' | 'note';
  rule: string;
  message: string;
}

export interface ProbeResult {
  target: string;
  signingKeys: { kid?: string; kty?: string; alg?: string; pq: boolean }[];
  publishesTarget: boolean;
  advertisesTarget: boolean | undefined;
  publishesClassical: boolean;
  /** What the published state allows, from a verifier's point of view. */
  state: 'classical only' | 'target key published' | 'target key published and advertised' | 'target only';
  findings: ProbeFinding[];
}

const isPqKey = (k: Jwk) => k.kty === 'AKP';
const isSigningKey = (k: Jwk) => k.use !== 'enc';

export function assess(input: ProbeInput): ProbeResult {
  const { target, advertised, keys } = input;
  const findings: ProbeFinding[] = [];
  const signing = keys.filter(isSigningKey);
  const pqKeys = signing.filter(isPqKey);
  const targetKeys = pqKeys.filter((k) => k.alg === target);
  const classicalKeys = signing.filter((k) => !isPqKey(k) && k.kty !== 'oct');

  const publishesTarget = targetKeys.length > 0;
  const advertisesTarget = advertised ? advertised.includes(target) : undefined;
  const publishesClassical = classicalKeys.length > 0;

  for (const k of pqKeys.filter((x) => !x.alg)) {
    findings.push({ level: 'problem', rule: 'akp-key-without-alg', message: `AKP key ${k.kid ?? '(no kid)'} has no "alg". RFC 9964 requires it, and verifiers cannot tell which ML-DSA parameter set it is.` });
  }
  for (const k of signing.filter((x) => !x.kid)) {
    findings.push({ level: 'note', rule: 'key-without-kid', message: `A ${k.kty} key has no "kid". With more than one key published, verifiers have to guess or try each.` });
  }
  const other = pqKeys.filter((k) => k.alg && k.alg !== target);
  if (other.length) {
    findings.push({ level: 'note', rule: 'other-pq-key', message: `Publishes ${other.map((k) => k.alg).join(', ')}, not the target ${target}.` });
  }
  if (publishesTarget && advertisesTarget === false) {
    findings.push({ level: 'problem', rule: 'published-not-advertised', message: `A ${target} key is in the JWKS but the discovery document does not list ${target} for ID tokens. Clients that read discovery will not expect it. (oidc-provider does this until the algorithm is enabled.)` });
  }
  if (!publishesTarget && advertisesTarget === true) {
    findings.push({ level: 'problem', rule: 'advertised-not-published', message: `Discovery lists ${target} but no ${target} key is in the JWKS, so such a token could not be verified.` });
  }
  if (advertised) {
    const dead = advertised.filter((a) => classifyAlg(a) === 'classical' || classifyAlg(a) === 'pq').filter((a) => {
      const family = a.startsWith('ML-DSA') ? 'AKP' : a.startsWith('ES') ? 'EC' : a === 'EdDSA' || a === 'Ed25519' ? 'OKP' : 'RSA';
      return !signing.some((k) => k.kty === family);
    });
    if (dead.length && !(dead.length === 1 && dead[0] === target)) {
      findings.push({ level: 'note', rule: 'advertised-without-key', message: `Discovery lists ${dead.join(', ')} with no key of that type published.` });
    }
  }
  if (input.jwksMaxAge === undefined) {
    findings.push({ level: 'note', rule: 'jwks-cache-unstated', message: 'The JWKS response states no cache lifetime. Verifiers keep their own copy for an unknown time, so wait before signing with a newly published key.' });
  } else if (publishesTarget || input.jwksMaxAge > 3600) {
    findings.push({ level: 'note', rule: 'jwks-cache-lifetime', message: `JWKS may be cached for ${input.jwksMaxAge} s. A newly published key is not visible to every verifier until that long after publication.` });
  }

  const state: ProbeResult['state'] = !publishesTarget
    ? 'classical only'
    : !publishesClassical
      ? 'target only'
      : advertisesTarget
        ? 'target key published and advertised'
        : 'target key published';

  return {
    target,
    signingKeys: signing.map((k) => ({ kid: k.kid, kty: k.kty, alg: k.alg, pq: isPqKey(k) })),
    publishesTarget,
    advertisesTarget,
    publishesClassical,
    state,
    findings,
  };
}
