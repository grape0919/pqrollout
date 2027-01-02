# What the experiments found

Each result was measured by running the library, server or runtime named, at the versions given.
The commands run from a clone of this repository and need Node.js 24.7 or later unless they say otherwise.

## JWKS compatibility harness

Runs real relying-party libraries against a local JWKS endpoint through the stages of a signing-key
migration from RS256 to ML-DSA-65 (RFC 9964) and records which ones accept, reject or break.

```
npm install
npm run matrix                 # needs Node >= 24.7 (ML-DSA in node:crypto)
```

To test an older runtime against the same key material:

```
node src/harness/run.ts --save-fixtures
PQR_FIXTURES=results/fixtures.json npx node@22 --experimental-strip-types src/harness/run.ts
```

Results are written to `results/jwks-matrix.node<major>.md` and `.json`.

## Findings so far (2026-12-14, Node 22.24 / 24.20 / 26.15)

Stacks tested: jose 6.3.1, 5.10.0, 4.15.9; jsonwebtoken 9.0.3 with jwks-rsa 3.2.2 (directly, via
express-jwt 8.5.1 and via passport-jwt 4.0.1); fast-jwt 6.3.8 with get-jwks 11.0.3; aws-jwt-verify 5.2.1.

1. **Publishing an ML-DSA key next to the RSA key broke nothing.** Every stack kept verifying RS256
   tokens with the AKP key listed first or last, with a malformed AKP entry, and with an unknown
   `kty` in the set (S2, S3, S5, S6).
2. **Only one combination could verify an ML-DSA-65 token: jose v6 on Node 24 or later.** jose v6 on
   Node 22 fails, and so does every other stack on every runtime (S7 to S9).
   **"v6" means 6.1.0 or later.** `npm run jose-versions` fetches individual releases and checks
   signing, verifying with a key, and verifying through a JWKS against `node:crypto`: 6.0.0 and
   6.0.13 fail all three, and ten releases from 6.1.0 to 6.3.1 pass all three (Node 24.20 and
   26.15; `results/jose-versions.node<major>.md`). The source of all fourteen 6.0.x releases has no
   ML-DSA. A project locked to jose 6.0.x is therefore reported as a blocker, and a declared range
   such as `^6.0.0` with no lockfile as unknown.
3. **The jsonwebtoken family cannot be put into an "accept both" state.** jwks-rsa drops AKP keys, and
   jsonwebtoken itself rejects an ML-DSA key handed to it directly ("Unknown key type"). This covers
   express-jwt, passport-jwt and @nestjs/jwt 12.0.5. fast-jwt rejects the key format as well.
4. Tokens without `kid` are rejected by fast-jwt + get-jwks and aws-jwt-verify even with a
   classical-only JWKS (control S1n), so their S4 and S8 failures are not caused by the migration.

### More libraries (2026-12-19, Node 22.24 / 24.20 / 26.15)

`npm run libraries` installs pinned versions of 21 more libraries into a temporary directory
and asks each two questions: with an RSA and an ML-DSA-65 key in the JWKS, does an RS256 token
still verify (accept-new, for those that read a JWKS), and does an ML-DSA-65 token verify with the
library set up to expect it where it can be (emit-new). Libraries that sign (better-auth,
@azure/msal-node) are asked instead to issue an ML-DSA-65 token that node:crypto then verifies. A
control with only the RSA key has to pass first, and the control token with a damaged signature has
to be rejected: a library that accepts it is not checking signatures on that path, and its other
answers say only whether the algorithm is let through. The control passed for all of them on all
three runtimes, and every verifier rejected the damaged signature except next-auth 5 (point 8).
Results: `results/libraries.node<major>.md`.

5. **openid-client 6.9.1 and oauth4webapi 3.8.9 accept ML-DSA-65 tokens** on Node 24 and 26.
   openid-client 6 verifies signatures through oauth4webapi (jose is only used there to decrypt),
   and `npm run oauth4webapi-versions` puts the boundary at **oauth4webapi 3.8.0**: 3.1.1 to 3.7.0
   reject the algorithm, 3.8.0 to 3.8.9 accept it (`results/oauth4webapi-versions.node<major>.md`).
   openid-client 6.0 to 6.9 allow oauth4webapi from 3.1 up, so the lockfile decides; the detector
   reads it and judges openid-client 6 by the oauth4webapi it gets. The openid-client measurement
   turns on `enableNonRepudiationChecks`, so the ID token's signature is checked against the JWKS;
   by default it is not (see point 8).
6. **node-jose 2.2.0 breaks as soon as the ML-DSA key is published.** `JWK.asKeyStore` fails on a
   JWKS that holds an AKP key, so RS256 tokens stop verifying at accept-new, on every runtime. It
   is the only library measured here that breaks at that stage.
7. **Everything else rejects ML-DSA-65 tokens:** openid-client 5.7.1 (through jose 4.15.9),
   express-oauth2-jwt-bearer 1.11.0 (its `tokenSigningAlg` option does not allow it),
   @okta/jwt-verifier 4.0.2, google-auth-library 10.9.1, @clerk/backend 2.36.0 (RS256, RS384, RS512
   only), @fastify/jwt 10.2.10 and 9.1.0, hono/jwt and hono/jwk 5.0.8 and 4.13.28 (added 2027-01-02), koa-jwt 4.0.4, jws 4.0.1, jsrsasign 11.1.5, jwt-simple 0.5.6, njwt
   2.0.1 and @tsndr/cloudflare-worker-jwt 3.2.4. All of them kept accepting RS256 with the ML-DSA key
   in the set. So do next-auth 4.24.15 (through openid-client 5 and jose 4), keycloak-connect 26.1.1
   (it verifies every token with RSA-SHA256 whatever the header says, and cannot convert an AKP
   key), firebase-admin 14.7.0 (`verifyIdToken` accepts RS256 only; Google issues the tokens) and
   supertokens-node 24.1.0 (jose 4.15.9 underneath; the SuperTokens core signs).
8. **next-auth 5 (Auth.js, 5.0.0-beta.32) lets an ML-DSA-65 ID token through, because it does not
   check the ID token's signature at all.** It takes the ID token from the token endpoint and
   relies on TLS, which OpenID Connect allows for the code flow; it accepted the control token with
   a damaged signature. oauth4webapi, which it uses, behaves this way unless
   `validateApplicationLevelSignature` is called, and on this path every release from 3.1.1 lets
   ML-DSA-65 through once the provider's metadata lists it, on Node 22 too
   (`results/oauth4webapi-versions.*`, the id-token column). openid-client 6 does the same by
   default. So for these the migration needs nothing from the library; it is also a reminder that
   the signature is not what protects that token.
9. **better-auth 1.7.31 can issue ML-DSA-65 tokens.** Its jwt plugin, given
   `keyPairConfig: { alg: 'ML-DSA-65' }`, published the key in its JWKS and signed tokens that
   node:crypto verified (Node 24 and 26). The value is not in its TypeScript types, so it needs a
   cast, and it signs through jose, so it needs jose 6.1.0 or later. @azure/msal-node 7.2.5 cannot:
   it signs client assertions with jsonwebtoken, PS256 or RS256 only, and rejects an ML-DSA key.

Not yet covered: JWE key transport, the @better-auth/oauth-provider flow itself, composite
signatures (still an IETF draft), and anything outside Node.

## Token size experiment

```
npm run token-size
PQR_TARGETS="nginx=http://127.0.0.1:18081/" npm run token-size   # add real servers to probe
```

Findings (2026-12-14; Node 24.20, nginx 1.30.9, Apache 2.4.72, Caddy 2.11.9, HAProxy 3.4.9, all with
default settings, run from the official Docker images):

| payload | ES256 | RS256 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|---|
| minimal (158 B of claims) | 362 | 618 | 3,508 | 4,693 | 6,451 |
| typical (442 B) | 741 | 997 | 3,887 | 5,072 | 6,830 |
| heavy (1,647 B) | 2,347 | 2,603 | 5,493 | 6,678 | 8,436 |

1. **The browser cookie limit (4,096 bytes) is the constraint that bites.** An ML-DSA-65 or ML-DSA-87
   token never fits in one cookie, even with minimal claims. ML-DSA-44 fits only while the claims stay
   small. This is computed from the limit, not tested in a browser.
2. **HTTP header limits were mostly not a problem.** As a bearer header or a cookie header, every
   token passed every server except the 8.4 KB one (ML-DSA-87, heavy claims), which nginx and Apache
   rejected with 400.
3. Sending two such tokens in one request (bearer plus an ID token cookie) also hit the default
   16 KB total in Node (431) and HAProxy (431) for ML-DSA-87 with heavy claims.

Not tested: cloud load balancers and API gateways, CDN limits, HTTP/2, real browsers, session
libraries that split cookies into chunks.

## Issuer side: who can sign ML-DSA

```
npm run signers                               # current runtime
npx -y node@22 src/harness/signers.ts         # another runtime
```

Asks each library to sign an ML-DSA-65 JWT and counts it only if `node:crypto` verifies the
result. Also starts `oidc-provider` with an AKP signing key, reads what it advertises, and obtains
an ID token and a JWT access token from it.
Results: `results/signers.node<major>.md`.

### Findings (2026-12-16, Node 22.24 / 24.20 / 26.15)

1. **Signing has the same single path as verifying: jose v6 on Node 24 or later.** jose v4 and v5,
   jsonwebtoken 9.0.3, @nestjs/jwt 12.0.5 and fast-jwt 6.3.8 refuse the algorithm name. On Node 22
   an ML-DSA key cannot even be created.
2. **oidc-provider 9.16.1 supports ML-DSA on Node 24.7 or later, but not by default.** Given an AKP
   key with default settings it publishes the key in its JWKS and keeps advertising RS256 only.
   After adding `ML-DSA-65` to `enabledJWA.idTokenSigningAlgValues` it advertises it.
3. **Once enabled, oidc-provider really issues ML-DSA-65 tokens** (Node 24.20 and 26.15). An ID
   token obtained through a full authorization-code login (client registered with
   `id_token_signed_response_alg: ML-DSA-65`) and a JWT access token from the client-credentials
   grant (resource server configured with `jwt.sign.alg`) both carry the ML-DSA-65 header, verify
   with `node:crypto`, and verify with jose v6 reading the provider's own JWKS. They are 4,592 and
   4,755 bytes with minimal claims, so neither fits in one 4,096-byte cookie. The login used the
   library's built-in development pages on a local server; no real deployment and no refresh or
   logout tokens were tried. **9.5.0 gives the same results in every row**, and it is the first
   release with the algorithm: the source of 9.4.2 does not mention ML-DSA (read, not run). The
   default algorithm lists are the same from 9.0.0 to 9.16.1.
4. So an issuer built on jsonwebtoken or @nestjs/jwt has to change library before it can change
   algorithm, which is a larger step than a configuration change.

Not covered: Keycloak and other identity servers, hosted identity providers, JWE.
