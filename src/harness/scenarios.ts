import type { JwksVariant, TokenAlg } from './fixtures.ts';

export interface Scenario {
  id: string;
  /** What the issuer has published. */
  jwks: JwksVariant;
  /** What the issuer is signing with. */
  tokenAlg: TokenAlg;
  tokenHasKid: boolean;
  /** Which rollout phase this situation belongs to. */
  phase: 'baseline' | 'accept-new' | 'emit-new' | 'reject-old';
  question: string;
}

export const SCENARIOS: Scenario[] = [
  {
    id: 'S1',
    jwks: 'classical-only',
    tokenAlg: 'RS256',
    tokenHasKid: true,
    phase: 'baseline',
    question: 'Sanity check: classical JWKS, classical token.',
  },
  {
    id: 'S1n',
    jwks: 'classical-only',
    tokenAlg: 'RS256',
    tokenHasKid: false,
    phase: 'baseline',
    question: 'Control for S4/S8: does this stack accept a token without kid at all?',
  },
  {
    id: 'S2',
    jwks: 'mixed-akp-last',
    tokenAlg: 'RS256',
    tokenHasKid: true,
    phase: 'accept-new',
    question: 'Issuer adds an ML-DSA key to the JWKS. Do existing RS256 tokens still verify?',
  },
  {
    id: 'S3',
    jwks: 'mixed-akp-first',
    tokenAlg: 'RS256',
    tokenHasKid: true,
    phase: 'accept-new',
    question: 'Same as S2 but the ML-DSA key is listed first.',
  },
  {
    id: 'S4',
    jwks: 'mixed-akp-last',
    tokenAlg: 'RS256',
    tokenHasKid: false,
    phase: 'accept-new',
    question: 'RS256 token without kid against a mixed JWKS.',
  },
  {
    id: 'S5',
    jwks: 'mixed-akp-no-alg',
    tokenAlg: 'RS256',
    tokenHasKid: true,
    phase: 'accept-new',
    question: 'The ML-DSA entry is malformed (no alg). Does it take RS256 verification down with it?',
  },
  {
    id: 'S6',
    jwks: 'mixed-unknown-kty',
    tokenAlg: 'RS256',
    tokenHasKid: true,
    phase: 'accept-new',
    question: 'JWKS contains a key type nobody knows yet. Is it skipped?',
  },
  {
    id: 'S7',
    jwks: 'mixed-akp-last',
    tokenAlg: 'ML-DSA-65',
    tokenHasKid: true,
    phase: 'emit-new',
    question: 'Issuer starts signing with ML-DSA-65. Does this verifier accept it?',
  },
  {
    id: 'S8',
    jwks: 'mixed-akp-last',
    tokenAlg: 'ML-DSA-65',
    tokenHasKid: false,
    phase: 'emit-new',
    question: 'ML-DSA-65 token without kid against a mixed JWKS.',
  },
  {
    id: 'S9',
    jwks: 'pq-only',
    tokenAlg: 'ML-DSA-65',
    tokenHasKid: true,
    phase: 'reject-old',
    question: 'Classical key retired. ML-DSA-65 token against a PQ-only JWKS.',
  },
];

/** How the verifier is configured. */
export type VerifierConfig = 'legacy' | 'dual';

export const ALLOWLISTS: Record<VerifierConfig, string[]> = {
  // What almost every deployment has today.
  legacy: ['RS256'],
  // What a verifier in the "accept-new" phase would be configured with.
  dual: ['RS256', 'ML-DSA-65'],
};
