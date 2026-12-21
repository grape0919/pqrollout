# Issuer side: signing ML-DSA-65 (Node 22.24.0, OpenSSL 3.5.10)

A library row is "yes" only if node:crypto verifies the token it produced.

| subject | version | result | detail |
|---|---|---|---|
| jose v6 SignJWT | 6.3.1 | no | runtime cannot create an ML-DSA key |
| jose v5 SignJWT | 5.10.0 | no | runtime cannot create an ML-DSA key |
| jose v4 SignJWT | 4.15.9 | no | runtime cannot create an ML-DSA key |
| jsonwebtoken.sign | 9.0.3 | no | runtime cannot create an ML-DSA key |
| @nestjs/jwt JwtService.signAsync | 12.0.5 | no | runtime cannot create an ML-DSA key |
| fast-jwt createSigner | 6.3.8 | no | runtime cannot create an ML-DSA key |
| oidc-provider, RSA key only (control) | 9.16.1 | yes | advertises id_token algs [RS256]; JWKS publishes [RSA] |
| oidc-provider, RSA + ML-DSA-65 keys, default settings | 9.16.1 | no | runtime cannot create an ML-DSA key |
| oidc-provider, RSA + ML-DSA-65 keys, ML-DSA-65 enabled in enabledJWA | 9.16.1 | no | runtime cannot create an ML-DSA key |
| oidc-provider, ML-DSA-65 key only, enabled in enabledJWA | 9.16.1 | no | runtime cannot create an ML-DSA key |
| oidc-provider issues an ID token (authorization code flow) | 9.16.1 | no | runtime cannot create an ML-DSA key |
| oidc-provider issues a JWT access token (client credentials) | 9.16.1 | no | runtime cannot create an ML-DSA key |
| oidc-provider, RSA key only (control) | 9.5.0 | yes | advertises id_token algs [RS256]; JWKS publishes [RSA] |
| oidc-provider, RSA + ML-DSA-65 keys, default settings | 9.5.0 | no | runtime cannot create an ML-DSA key |
| oidc-provider, RSA + ML-DSA-65 keys, ML-DSA-65 enabled in enabledJWA | 9.5.0 | no | runtime cannot create an ML-DSA key |
| oidc-provider, ML-DSA-65 key only, enabled in enabledJWA | 9.5.0 | no | runtime cannot create an ML-DSA key |
| oidc-provider issues an ID token (authorization code flow) | 9.5.0 | no | runtime cannot create an ML-DSA key |
| oidc-provider issues a JWT access token (client credentials) | 9.5.0 | no | runtime cannot create an ML-DSA key |
