// NestJS-style strategy: key from remote JWKS, algorithm list from configuration.
import { ExtractJwt, Strategy } from 'passport-jwt';
import { passportJwtSecret } from 'jwks-rsa';

export function buildStrategy(config: { issuer: string; jwksUri: string; algorithms: string[] }) {
  return new Strategy(
    {
      secretOrKeyProvider: passportJwtSecret({ jwksUri: config.jwksUri, cache: true }),
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      issuer: config.issuer,
      algorithms: config.algorithms as any,
    },
    (payload: unknown, done: (e: unknown, u?: unknown) => void) => done(null, payload),
  );
}
