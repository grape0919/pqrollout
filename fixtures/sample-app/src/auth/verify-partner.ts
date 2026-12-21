// Partner tokens verified with jose and a remote key set.
import { createRemoteJWKSet, jwtVerify } from 'jose';

const partnerKeys = createRemoteJWKSet(new URL('https://partner.example.com/.well-known/jwks.json'));

export async function verifyPartner(token: string) {
  const { payload } = await jwtVerify(token, partnerKeys, { issuer: 'https://partner.example.com' });
  return payload;
}
