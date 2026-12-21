// Issuer at stage "reject-old".
import { SignJWT, type CryptoKey } from 'jose';

export function issueAccessToken(subject: string, signingKey: CryptoKey, kid: string) {
  return new SignJWT({ sub: subject })
    .setProtectedHeader({ alg: 'ML-DSA-65', kid })
    .setIssuer('https://issuer.example')
    .setAudience('api://orders')
    .setExpirationTime('10m')
    .sign(signingKey);
}
