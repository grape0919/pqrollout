// What each verifier library can do with an ML-DSA (RFC 9964) token.
// Every "tested" entry comes from the harness in src/harness; see results/.
// Entries marked "untested" were not measured.

export interface Capability {
  /** Can it verify an ML-DSA-65 JWT? */
  mlDsa: 'yes' | 'no' | 'untested';
  /** Version that was measured. */
  tested?: string;
  /** Applies only from this major version up. */
  sinceMajor?: number;
  /** Applies only from this exact version up; older ones do not have it. */
  since?: string;
  /** Minimum Node.js for the capability (ML-DSA in node:crypto). */
  needsNode?: string;
  note: string;
  /**
   * Whether the detector reads this library's call sites. 'key-source' libraries only supply
   * keys to a verifier whose call is read elsewhere. Anything else (the default) signs or
   * verifies tokens itself in calls the detector does not read.
   */
  calls?: 'read' | 'key-source';
  /**
   * A general JWT library whose calls are not read: what goes through it is the project's own, so it
   * fails the gate until it is declared. Without this, the library checks tokens that another party issues.
   */
  own?: boolean;
  /** What the library does with tokens, for a library whose calls are not read. */
  role?: string;
  /**
   * Which imports of the package count, by the part after its name ("" for the package itself,
   * "server" for `@clerk/nextjs/server`). Browser clients of a server library sign nothing.
   */
  subpaths?: { only?: RegExp; except?: RegExp };
  /**
   * The dependency that verifies signatures, by major version of this library, when that is
   * what decides: openid-client 6 verifies through oauth4webapi, 5 through jose. Its version
   * is read from the lockfile.
   */
  verifiesThrough?: Record<number, string>;
}

export const CAPABILITIES: Record<string, Capability> = {
  jose: {
    mlDsa: 'yes',
    tested: '6.1.0 to 6.3.1, ten releases (yes); 6.0.0, 6.0.13, 5.10.0, 4.15.9 (no)',
    sinceMajor: 6,
    since: '6.1.0',
    needsNode: '24.7',
    note: 'Signs and verifies ML-DSA from 6.1.0, and only on Node 24.7 or later. 6.0.x, v5 and v4 reject the algorithm.',
    calls: 'read',
  },
  jsonwebtoken: {
    mlDsa: 'no',
    tested: '9.0.3',
    note: 'Rejects ML-DSA keys ("Unknown key type") even when the key is supplied directly.',
    calls: 'read',
  },
  'jwks-rsa': {
    mlDsa: 'no',
    tested: '3.2.2',
    note: 'Ignores AKP keys in a JWKS, so an ML-DSA key is never returned to the verifier.',
    calls: 'key-source',
  },
  'passport-jwt': {
    mlDsa: 'no',
    tested: '4.0.1',
    note: 'Verifies through jsonwebtoken.',
    calls: 'read',
  },
  'express-jwt': {
    mlDsa: 'no',
    tested: '8.5.1',
    note: 'Verifies through jsonwebtoken.',
    calls: 'read',
  },
  '@nestjs/jwt': {
    mlDsa: 'no',
    tested: '12.0.5',
    note: 'Verifies through jsonwebtoken.',
    calls: 'read',
  },
  'fast-jwt': {
    mlDsa: 'no',
    tested: '6.3.8',
    note: 'Rejects the ML-DSA public key format.',
    calls: 'read',
  },
  'get-jwks': {
    mlDsa: 'no',
    tested: '11.0.3',
    note: 'Could not fetch an ML-DSA key from a JWKS.',
    calls: 'key-source',
  },
  'aws-jwt-verify': {
    mlDsa: 'no',
    tested: '5.2.1',
    note: 'Allows only EC, RSA and OKP key types.',
    calls: 'read',
  },
  'oidc-provider': {
    mlDsa: 'yes',
    tested: '9.16.1 and 9.5.0 (yes); 9.4.2 has no ML-DSA in its source',
    since: '9.5.0',
    needsNode: '24.7',
    note: 'Issuer. Publishes an ML-DSA key in its JWKS by default but only advertises ML-DSA for ID tokens once it is listed in enabledJWA.idTokenSigningAlgValues. Needs Node 24.7 or later. With that, and the client asking for it, it issues ML-DSA ID tokens and JWT access tokens. Present from 9.5.0; 9.4.2 and earlier do not know the algorithm.',
    calls: 'read',
  },
  'hono/jwt': { mlDsa: 'no', tested: 'hono 5.0.8 and 4.13.28', note: 'Part of hono. Rejects a token whose header names ML-DSA ("jwt header is invalid"): its list of algorithms is fixed.', calls: 'read' },
  'hono/jwk': { mlDsa: 'no', tested: 'hono 5.0.8 and 4.13.28', note: 'Part of hono. Rejects an ML-DSA token, also when the key set holds the key; an ML-DSA key beside the others does not break RS256 tokens.', calls: 'read' },
  'koa-jwt': { mlDsa: 'no', tested: '4.0.4', note: 'Rejects an ML-DSA key ("Unknown key type"); it verifies through jsonwebtoken.', role: 'verifies tokens in Koa middleware' },
  '@fastify/jwt': { mlDsa: 'no', tested: '10.2.10 and 9.1.0', note: 'Rejects an ML-DSA public key when it is configured ("Unsupported PEM PCKS8 public key"); it verifies through fast-jwt.', calls: 'read' },
  'express-oauth2-jwt-bearer': { mlDsa: 'no', tested: '1.11.0', note: 'Its tokenSigningAlg option does not allow ML-DSA, and it verifies through jose 4.', calls: 'read' },
  'openid-client': {
    mlDsa: 'yes',
    tested: '6.9.1 with oauth4webapi 3.8.9 (yes); 5.7.1 (no)',
    sinceMajor: 6,
    needsNode: '24.7',
    verifiesThrough: { 5: 'jose', 6: 'oauth4webapi' },
    note: 'Version 6 verifies signatures through oauth4webapi, which accepts ML-DSA from 3.8.0 on Node 24.7 or later; version 5 verifies through jose 4 and rejects the key type. By default version 6 does not check the signature of the ID token from the token endpoint (it relies on TLS), so there an ML-DSA ID token passes with any oauth4webapi 3; the version matters where signatures are checked, as with enableNonRepudiationChecks.',
    role: 'validates ID tokens from an identity provider and can sign client assertions',
  },
  'next-auth': {
    mlDsa: 'yes',
    tested: '5.0.0-beta.32 (yes, signature not checked); 4.24.15 (no)',
    sinceMajor: 5,
    note: "Version 4 verifies the ID token through openid-client 5 and jose 4, which reject the key type. Version 5 (Auth.js) does not check the signature of the ID token it gets from the token endpoint; it relies on TLS, as OpenID Connect allows. So there an ML-DSA ID token passes once the provider's discovery document lists the algorithm, with any oauth4webapi 3 and any Node.",
    role: 'validates ID tokens from identity providers',
  },
  'keycloak-connect': {
    mlDsa: 'no',
    tested: '26.1.1',
    note: 'Verifies every token with RSA-SHA256, whatever its header says, and cannot convert an ML-DSA (AKP) key ("Unsupported key type"). A realm that publishes one does not break RS256 tokens: keys are looked up by kid.',
    role: 'verifies tokens issued by Keycloak',
  },
  'jwt-simple': { mlDsa: 'no', tested: '0.5.6', note: 'Rejects the algorithm ("Algorithm not supported").', role: 'signs and verifies tokens' },
  // Libraries that sign or verify tokens themselves. Their calls are not read; they are listed
  // so that using one is reported instead of passing unnoticed.
  'google-auth-library': { mlDsa: 'no', tested: '10.9.1', note: 'verifySignedJwtWithCertsAsync rejects an ML-DSA token ("Unsupported crypto operation"). It signs through jws, which knows no ML-DSA either.', role: 'verifies Google ID tokens and signs service-account assertions' },
  'firebase-admin': {
    mlDsa: 'no',
    tested: '14.7.0',
    note: 'verifyIdToken accepts RS256 only ("incorrect algorithm"); custom tokens are signed RS256 with the service account key. Google issues the ID tokens, so the change is Google\'s to make.',
    role: 'verifies Firebase ID tokens and signs custom tokens',
  },
  oauth4webapi: {
    mlDsa: 'yes',
    tested: '3.8.0 to 3.8.9 (yes); 3.7.0 and earlier (no), see results/oauth4webapi-versions.*',
    since: '3.8.0',
    needsNode: '24.7',
    note: 'Verifies ML-DSA signatures from 3.8.0, on Node 24.7 or later; 3.7.0 and earlier reject the algorithm. An ID token from the token endpoint is not signature-checked unless validateApplicationLevelSignature is called, and there every 3.x release lets ML-DSA through.',
    role: 'validates ID tokens and JWT responses and can sign client assertions',
  },
  'better-auth': {
    mlDsa: 'yes',
    tested: '1.7.31 with jose 6.3.1',
    needsNode: '24.7',
    verifiesThrough: { 1: 'jose' },
    note: "Its jwt plugin issues ML-DSA-65 tokens that verify against its JWKS when keyPairConfig.alg is 'ML-DSA-65' (the default is EdDSA). That value is not in its TypeScript types, so it needs a cast. It signs through jose, so jose 6.1.0 or later and Node 24.7 or later.",
    role: 'can issue signed tokens through its JWT and OAuth provider plugins',
  },
  '@better-auth/oauth-provider': { mlDsa: 'untested', note: "Not measured itself. It signs ID tokens with better-auth's jwt plugin keys, which can be ML-DSA-65 (measured on better-auth 1.7.31).", role: 'issues tokens as an OAuth provider' },
  '@azure/msal-node': {
    mlDsa: 'no',
    tested: '7.2.5',
    note: 'Signs client assertions with jsonwebtoken, PS256 or RS256 only; an ML-DSA private key is rejected ("Unknown key type"). What Entra ID accepts is Microsoft\'s to change.',
    role: 'signs client assertions when the app authenticates with a certificate',
  },
  '@okta/jwt-verifier': { mlDsa: 'no', tested: '4.0.2', note: 'Rejects the algorithm ("Unsupported signing algorithm"); it verifies through njwt.', role: 'verifies tokens issued by Okta' },
  '@clerk/backend': { mlDsa: 'no', tested: '2.36.0', note: 'Accepts RS256, RS384 and RS512 only.', role: 'verifies Clerk session tokens' },
  'supertokens-node': {
    mlDsa: 'no',
    tested: '24.1.0',
    note: 'Verifies its access tokens through jose 4, which rejects the algorithm ("Unsupported \"alg\" value for a JSON Web Key Set"). The tokens are signed by the SuperTokens core, not in Node.',
    role: 'verifies access tokens signed by the SuperTokens core',
  },
  jws: { mlDsa: 'no', tested: '4.0.1', note: 'Rejects the algorithm name.', role: 'signs and verifies JWS' },
  'node-jose': {
    mlDsa: 'no',
    tested: '2.2.0',
    note: 'JWK.asKeyStore fails on a JWKS that holds an ML-DSA (AKP) key ("unsupported key type"), so the issuer adding the key breaks RS256 verification as well, at accept-new already.',
    role: 'signs and verifies JWS',
  },
  jsrsasign: { mlDsa: 'no', tested: '11.1.5', note: 'Cannot read an ML-DSA public key.', role: 'signs and verifies JWS' },
  njwt: { mlDsa: 'no', tested: '2.0.1', note: 'Rejects the algorithm ("Unsupported signing algorithm").', role: 'signs and verifies tokens' },
  '@tsndr/cloudflare-worker-jwt': { mlDsa: 'no', tested: '3.2.4', note: 'Rejects the algorithm ("algorithm not found").', role: 'signs and verifies tokens in Cloudflare Workers' },
  // On no measurement: listed so that they are named instead of passed over.
  '@elysiajs/jwt': { mlDsa: 'untested', note: 'Not measured.', role: 'signs and verifies tokens in Elysia' },
  '@zaubrik/djwt': { mlDsa: 'untested', note: 'Not measured.', role: 'signs and verifies tokens' },
  'oslo/jwt': { mlDsa: 'untested', note: 'Not measured.', role: 'signs and verifies tokens' },
  '@oslojs/jwt': { mlDsa: 'untested', note: 'Not measured.', role: 'takes tokens apart for the caller to verify' },
  jwa: { mlDsa: 'untested', note: 'Not measured.', role: 'signs and verifies for JWS' },
  'passport-azure-ad': { mlDsa: 'untested', note: 'Not measured.', role: 'verifies tokens issued by Microsoft' },
  'express-openid-connect': { mlDsa: 'untested', note: 'Not measured.', role: 'validates ID tokens from an identity provider' },
  '@auth0/nextjs-auth0': { mlDsa: 'untested', note: 'Not measured.', role: 'validates ID tokens issued by Auth0' },
  '@auth/core': { mlDsa: 'untested', note: 'Not measured.', role: 'validates ID tokens from identity providers' },
  '@workos-inc/node': { mlDsa: 'untested', note: 'Not measured.', role: 'verifies tokens issued by WorkOS' },
  '@clerk/nextjs': { mlDsa: 'no', note: 'Not measured itself; verifies through @clerk/backend, which accepts RS256, RS384 and RS512 only (measured on 2.36.0).', role: 'verifies Clerk session tokens on the server', subpaths: { only: /^server$/ } },
  '@clerk/express': { mlDsa: 'no', note: 'Not measured itself; verifies through @clerk/backend, which accepts RS256, RS384 and RS512 only (measured on 2.36.0).', role: 'verifies Clerk session tokens' },
  '@clerk/clerk-sdk-node': { mlDsa: 'no', note: 'Not measured itself; the older Clerk SDK for Node, which verifies through @clerk/backend (RS256, RS384 and RS512 only, measured on 2.36.0).', role: 'verifies Clerk session tokens' },
  '@clerk/fastify': { mlDsa: 'no', note: 'Not measured itself; verifies through @clerk/backend, which accepts RS256, RS384 and RS512 only (measured on 2.36.0).', role: 'verifies Clerk session tokens' },
};

// The browser side of a library that also has a server side.
const CLIENT = /(^|\/)(client|react|vue|svelte|solid)(\/|$)/;
CAPABILITIES['better-auth']!.subpaths = { except: CLIENT };
CAPABILITIES['@better-auth/oauth-provider']!.subpaths = { except: CLIENT };
CAPABILITIES['next-auth']!.subpaths = { except: CLIENT };

for (const name of ['koa-jwt', '@fastify/jwt', 'jwt-simple', 'jws', 'jwa', 'node-jose', 'jsrsasign', 'njwt', '@tsndr/cloudflare-worker-jwt', 'hono/jwt', 'hono/jwk', '@elysiajs/jwt', '@zaubrik/djwt', 'oslo/jwt', '@oslojs/jwt']) {
  CAPABILITIES[name]!.own = true;
}

/** The listed library an import specifier belongs to, if any: 'jose/jwt/verify' is jose. */
export function libraryOf(specifier: string): string | undefined {
  // The same functions under the path of hono's own sources: `import { Jwt } from 'hono/utils/jwt'`.
  const spec = specifier.replace(/^hono\/utils\/jwt(?:\/(?:jwt|index))?(?:\.js)?$/, 'hono/jwt');
  // The longest name first, so '@clerk/nextjs' is not mistaken for something shorter.
  for (const lib of LIBRARIES_LONGEST_FIRST) {
    if (spec !== lib && !spec.startsWith(`${lib}/`)) continue;
    const rest = spec.slice(lib.length + 1);
    const s = CAPABILITIES[lib]!.subpaths;
    if (s?.only && !s.only.test(rest)) return undefined;
    if (s?.except && rest && s.except.test(rest)) return undefined;
    return lib;
  }
  return undefined;
}

/** -1, 0 or 1 comparing the leading x.y.z of two versions; undefined if either cannot be read. */
export function compareVersions(a: string, b: string): number | undefined {
  const parse = (v: string) => /(\d+)\.(\d+)(?:\.(\d+))?/.exec(v)?.slice(1).map((n) => Number(n ?? 0));
  const x = parse(a);
  const y = parse(b);
  if (!x || !y) return undefined;
  for (let i = 0; i < 3; i++) if (x[i]! !== y[i]!) return x[i]! < y[i]! ? -1 : 1;
  return 0;
}

export const JWT_LIBRARIES = Object.keys(CAPABILITIES);
const LIBRARIES_LONGEST_FIRST = [...JWT_LIBRARIES].sort((a, b) => b.length - a.length);

export type AlgClass = 'hmac' | 'classical' | 'pq' | 'none-alg' | 'other';

export function classifyAlg(alg: string): AlgClass {
  if (/^HS(256|384|512)$/.test(alg)) return 'hmac';
  if (/^(RS|PS|ES)(256|384|512)$|^ES256K$|^EdDSA$|^Ed25519$|^Ed448$/.test(alg)) return 'classical';
  if (/^ML-DSA-(44|65|87)/.test(alg)) return 'pq';
  if (alg.toLowerCase() === 'none') return 'none-alg';
  return 'other';
}
