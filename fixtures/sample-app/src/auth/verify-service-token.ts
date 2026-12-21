// Service-to-service tokens: jsonwebtoken with an explicit allowlist.
import jwt from 'jsonwebtoken';
import jwksClient from 'jwks-rsa';
import { authConfig } from './config';

const client = jwksClient({ jwksUri: authConfig.jwksUri });

export function verifyServiceToken(token: string): Promise<unknown> {
  return new Promise((resolve, reject) => {
    jwt.verify(
      token,
      (header, cb) => client.getSigningKey(header.kid, (e, k) => cb(e, k?.getPublicKey())),
      { algorithms: ['RS256'], issuer: authConfig.issuer },
      (err, payload) => (err ? reject(err) : resolve(payload)),
    );
  });
}
