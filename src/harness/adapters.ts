// One adapter per relying-party stack. Each wires the library the way its own
// documentation shows for "verify a bearer token against a remote JWKS".
// verify() resolves when the token is accepted and rejects otherwise.
import { readFileSync } from 'node:fs';
import { createPublicKey, type KeyObject } from 'node:crypto';
import { JwtService } from '@nestjs/jwt';
import * as jose6 from 'jose';
import * as jose5 from 'jose5';
import * as jose4 from 'jose4';
import jsonwebtoken from 'jsonwebtoken';
import jwksRsa from 'jwks-rsa';
import { expressjwt } from 'express-jwt';
import passportJwt from 'passport-jwt';
import { createVerifier } from 'fast-jwt';
import buildGetJwks from 'get-jwks';
import { JwtVerifier } from 'aws-jwt-verify';

const version = (pkg: string): string =>
  JSON.parse(readFileSync(new URL(`../../node_modules/${pkg}/package.json`, import.meta.url), 'utf8')).version;

export interface VerifyInput {
  token: string;
  /** e.g. http://127.0.0.1:PORT/mixed-akp-last/jwks.json */
  jwksUri: string;
  origin: string;
  jwksPath: string;
  jwks: { keys: Record<string, unknown>[] };
  issuer: string;
  audience: string;
  algorithms: string[];
}

export interface Adapter {
  name: string;
  versions: string;
  /** False when the library offers no way to restrict accepted algorithms. */
  hasAllowlist?: boolean;
  verify(input: VerifyInput): Promise<void>;
}

function joseAdapter(name: string, pkg: string, mod: any): Adapter {
  return {
    name,
    versions: `jose@${version(pkg)}`,
    async verify(i) {
      const keySet = mod.createRemoteJWKSet(new URL(i.jwksUri));
      await mod.jwtVerify(i.token, keySet, {
        issuer: i.issuer,
        audience: i.audience,
        algorithms: i.algorithms,
      });
    },
  };
}

const bearer = (token: string) => ({ headers: { authorization: `Bearer ${token}` } });

const jsonwebtokenJwksRsa: Adapter = {
  name: 'jsonwebtoken + jwks-rsa',
  versions: `jsonwebtoken@${version('jsonwebtoken')}, jwks-rsa@${version('jwks-rsa')}`,
  verify(i) {
    const client = jwksRsa({ jwksUri: i.jwksUri, cache: false, rateLimit: false });
    return new Promise<void>((resolve, reject) => {
      jsonwebtoken.verify(
        i.token,
        (header, cb) => {
          client.getSigningKey(header.kid, (err, key) => cb(err, key?.getPublicKey()));
        },
        { algorithms: i.algorithms as any, issuer: i.issuer, audience: i.audience },
        (err) => (err ? reject(err) : resolve()),
      );
    });
  },
};

const expressJwtJwksRsa: Adapter = {
  name: 'express-jwt + jwks-rsa',
  versions: `express-jwt@${version('express-jwt')}, jwks-rsa@${version('jwks-rsa')}`,
  verify(i) {
    const middleware = expressjwt({
      secret: jwksRsa.expressJwtSecret({ jwksUri: i.jwksUri, cache: false, rateLimit: false }) as any,
      algorithms: i.algorithms as any,
      issuer: i.issuer,
      audience: i.audience,
    });
    return new Promise<void>((resolve, reject) => {
      Promise.resolve(
        middleware(bearer(i.token) as any, {} as any, (err?: unknown) => (err ? reject(err) : resolve())),
      ).catch(reject);
    });
  },
};

const passportJwtJwksRsa: Adapter = {
  name: 'passport-jwt + jwks-rsa',
  versions: `passport-jwt@${version('passport-jwt')}, jwks-rsa@${version('jwks-rsa')}`,
  verify(i) {
    return new Promise<void>((resolve, reject) => {
      const strategy: any = new passportJwt.Strategy(
        {
          secretOrKeyProvider: jwksRsa.passportJwtSecret({
            jwksUri: i.jwksUri,
            cache: false,
            rateLimit: false,
          }),
          jwtFromRequest: passportJwt.ExtractJwt.fromAuthHeaderAsBearerToken(),
          algorithms: i.algorithms as any,
          issuer: i.issuer,
          audience: i.audience,
        },
        (payload: unknown, done: (err: unknown, user?: unknown) => void) => done(null, payload),
      );
      strategy.success = () => resolve();
      strategy.fail = (info: unknown) =>
        reject(info instanceof Error ? info : new Error(`passport fail: ${String(info)}`));
      strategy.error = (err: unknown) => reject(err);
      strategy.authenticate(bearer(i.token), {});
    });
  },
};

const fastJwtGetJwks: Adapter = {
  name: 'fast-jwt + get-jwks',
  versions: `fast-jwt@${version('fast-jwt')}, get-jwks@${version('get-jwks')}`,
  async verify(i) {
    const getJwks = buildGetJwks({ jwksPath: i.jwksPath, max: 1, ttl: 1 });
    const verifier = createVerifier({
      key: async (decoded: any) =>
        getJwks.getPublicKey({
          kid: decoded.header.kid,
          alg: decoded.header.alg,
          domain: i.origin,
        }),
      algorithms: i.algorithms as any,
      allowedIss: i.issuer,
      allowedAud: i.audience,
    });
    await verifier(i.token);
  },
};

const awsJwtVerify: Adapter = {
  name: 'aws-jwt-verify',
  versions: `aws-jwt-verify@${version('aws-jwt-verify')}`,
  hasAllowlist: false,
  async verify(i) {
    // This library fetches JWKS over https only, so the JWKS is preloaded
    // through its documented cacheJwks() hook. It has no algorithm allowlist.
    const verifier = JwtVerifier.create({
      issuer: i.issuer,
      audience: i.audience,
      jwksUri: 'https://issuer.test/jwks.json',
    });
    verifier.cacheJwks(i.jwks as any);
    await verifier.verify(i.token);
  },
};

// ---- "direct key" adapters ----
// These bypass the JWKS-fetching helper and hand the verifier the right public
// key, selected by kid (or by matching alg when the token has no kid). They
// answer: is the limit in the key fetcher, or in the verifier itself?
function pickKey(i: VerifyInput): KeyObject {
  const header = JSON.parse(Buffer.from(i.token.split('.')[0]!, 'base64url').toString());
  const jwk =
    i.jwks.keys.find((k) => header.kid && k.kid === header.kid) ??
    i.jwks.keys.find((k) => k.alg === header.alg);
  if (!jwk) throw new Error('harness: no matching key in JWKS');
  return createPublicKey({ key: jwk as any, format: 'jwk' });
}

const jsonwebtokenDirect: Adapter = {
  name: 'jsonwebtoken (key given directly)',
  versions: `jsonwebtoken@${version('jsonwebtoken')}`,
  async verify(i) {
    jsonwebtoken.verify(i.token, pickKey(i), {
      algorithms: i.algorithms as any,
      issuer: i.issuer,
      audience: i.audience,
    });
  },
};

const nestJwtDirect: Adapter = {
  name: '@nestjs/jwt (key given directly)',
  versions: `@nestjs/jwt@${version('@nestjs/jwt')}, jsonwebtoken@${version('jsonwebtoken')}`,
  async verify(i) {
    const service = new JwtService({});
    await service.verifyAsync(i.token, {
      publicKey: pickKey(i).export({ type: 'spki', format: 'pem' }) as string,
      algorithms: i.algorithms as any,
      issuer: i.issuer,
      audience: i.audience,
    });
  },
};

const fastJwtDirect: Adapter = {
  name: 'fast-jwt (key given directly)',
  versions: `fast-jwt@${version('fast-jwt')}`,
  async verify(i) {
    const verifier = createVerifier({
      key: pickKey(i).export({ type: 'spki', format: 'pem' }) as string,
      algorithms: i.algorithms as any,
      allowedIss: i.issuer,
      allowedAud: i.audience,
    });
    verifier(i.token);
  },
};

export const ADAPTERS: Adapter[] = [
  joseAdapter('jose v6', 'jose', jose6),
  joseAdapter('jose v5', 'jose5', jose5),
  joseAdapter('jose v4', 'jose4', jose4),
  jsonwebtokenJwksRsa,
  expressJwtJwksRsa,
  passportJwtJwksRsa,
  fastJwtGetJwks,
  awsJwtVerify,
  jsonwebtokenDirect,
  nestJwtDirect,
  fastJwtDirect,
];
