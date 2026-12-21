export const authConfig = {
  issuer: process.env.AUTH_ISSUER ?? 'https://login.example.com',
  jwksUri: process.env.AUTH_JWKS_URI ?? 'https://login.example.com/.well-known/jwks.json',
  algorithms: (process.env.AUTH_ALGS ?? 'RS256').split(','),
};
