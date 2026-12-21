// Issuer at stage "accept-new".
import { SignJWT, type CryptoKey } from 'jose';

export function issueAccessToken(subject: string, signingKey: CryptoKey, kid: string) {
  return new SignJWT({ sub: subject })
    .setProtectedHeader({ alg: 'RS256', kid })
    .setIssuer('https://issuer.example')
    .setAudience('api://orders')
    .setExpirationTime('10m')
    .sign(signingKey);
}
