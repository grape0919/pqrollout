// Resource server at stage "accept-new".
import { createRemoteJWKSet, jwtVerify } from 'jose';

const jwks = createRemoteJWKSet(new URL('https://issuer.example/.well-known/jwks.json'));

export async function verifyAccessToken(token: string) {
  const { payload } = await jwtVerify(token, jwks, {
    issuer: 'https://issuer.example',
    audience: 'api://orders',
    algorithms: ['RS256', 'ML-DSA-65'],
  });
  return payload;
}
