# Issuer side: signing ML-DSA-65 (Node 26.15.0, OpenSSL 3.5.10)

A library row is "yes" only if node:crypto verifies the token it produced.

| subject | version | result | detail |
|---|---|---|---|
| jose v6 SignJWT | 6.3.1 | yes | 4579 bytes |
| jose v5 SignJWT | 5.10.0 | no | alg ML-DSA-65 is not supported either by JOSE or your javascript runtime |
| jose v4 SignJWT | 4.15.9 | no | alg ML-DSA-65 is not supported either by JOSE or your javascript runtime |
| jsonwebtoken.sign | 9.0.3 | no | "algorithm" must be a valid string enum value |
| @nestjs/jwt JwtService.signAsync | 12.0.5 | no | "algorithm" must be a valid string enum value |
| fast-jwt createSigner | 6.3.8 | no | The algorithm option must be one of the following values: HS256, HS384, HS512, ES256, ES384, ES512, RS256, RS384, RS512, PS256, PS384, PS512 |
| oidc-provider, RSA key only (control) | 9.16.1 | yes | advertises id_token algs [RS256]; JWKS publishes [RSA] |
| oidc-provider, RSA + ML-DSA-65 keys, default settings | 9.16.1 | no | advertises id_token algs [RS256]; JWKS publishes [RSA, AKP] |
| oidc-provider, RSA + ML-DSA-65 keys, ML-DSA-65 enabled in enabledJWA | 9.16.1 | yes | advertises id_token algs [RS256, ML-DSA-65]; JWKS publishes [RSA, AKP] |
| oidc-provider, ML-DSA-65 key only, enabled in enabledJWA | 9.16.1 | yes | advertises id_token algs [ML-DSA-65]; JWKS publishes [AKP] |
| oidc-provider issues an ID token (authorization code flow) | 9.16.1 | yes | 4592 bytes, verified with node:crypto; jose v6 verifies it through the provider's JWKS (kid mldsa65-2027) |
| oidc-provider issues a JWT access token (client credentials) | 9.16.1 | yes | 4755 bytes, verified with node:crypto; jose v6 verifies it through the provider's JWKS (kid mldsa65-2027) |
| oidc-provider, RSA key only (control) | 9.5.0 | yes | advertises id_token algs [RS256]; JWKS publishes [RSA] |
| oidc-provider, RSA + ML-DSA-65 keys, default settings | 9.5.0 | no | advertises id_token algs [RS256]; JWKS publishes [RSA, AKP] |
| oidc-provider, RSA + ML-DSA-65 keys, ML-DSA-65 enabled in enabledJWA | 9.5.0 | yes | advertises id_token algs [RS256, ML-DSA-65]; JWKS publishes [RSA, AKP] |
| oidc-provider, ML-DSA-65 key only, enabled in enabledJWA | 9.5.0 | yes | advertises id_token algs [ML-DSA-65]; JWKS publishes [AKP] |
| oidc-provider issues an ID token (authorization code flow) | 9.5.0 | yes | 4592 bytes, verified with node:crypto; jose v6 verifies it through the provider's JWKS (kid mldsa65-2027) |
| oidc-provider issues a JWT access token (client credentials) | 9.5.0 | yes | 4755 bytes, verified with node:crypto; jose v6 verifies it through the provider's JWKS (kid mldsa65-2027) |
