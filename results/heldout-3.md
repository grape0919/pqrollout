# Third check on repositories the detector had never seen (2026-12-19)

Four public repositories, shallow clones, default settings, no configuration. The detector was run
as it stood at commit f644091, before any of the fixes below. Every reported site was read in its
source context, and a pattern search over non-test files was used to look for calls the detector
did not report. One reviewer, no second opinion.
The reviewer was Claude, the AI model that also wrote the detector; no person has checked its
reading. Commit f644091 is from the history before the first public commit, which is not published, so
that exact version cannot be checked out.

| repository | commit | reported | right | wrong class | not production | missed |
|---|---|---|---|---|---|---|
| strapi/strapi | f7f04ea4aa | 11 | 11 | 0 | 0 | 0 |
| medusajs/medusa | 8966ff0b1a | 3 | 3 | 0 | 0 | 2 |
| Infisical/infisical | 6e44f3b3ba | 7 | 5 | 0 | 2 | 31 |
| TryGhost/Ghost | 0ca13397c7 | 15 | 14 | 1 | 0 | 1 |
| total | | 36 | 33 | 1 | 2 | 34 |

Of the 68 production sites that exist (33 + 1 + 34), 33 were found and classified correctly (49%).
The second check had 91%, the first had no missed call. This is by far the worst result, and
almost all of it is one repository that reaches its JWT library through its own wrapper.

Verdicts: 3 of 4 right (strapi, infisical, Ghost: "not ready", each with a real blocker and
public-key sites). medusa's was wrong: "could not tell whether public-key JWTs are used", while
two RS256 verifiers backed by JWKS exist and were missed.

## What went wrong

- **Missed, infisical (31 sites):** `backend/src/lib/crypto/cryptography/crypto.ts` returns
  `{ sign: jwtDep.sign, verify: jwtDep.verify, decode: jwtDep.decode }` from a function `jwt`, and
  the code calls `crypto.jwt().sign(...)` and `crypto.jwt().verify(...)` in 43 places under
  `backend/src`: 31 in production code, 1 in a database seed script, 9 in `*.integration-test.ts`
  files and 2 under `testing/`. None of these files imports a JWT library, so none was looked
  at. Several verify with a public key (Azure, GCP, OIDC and JWT machine identities) and two sign
  RS256 (a GitHub App and a Google service account).
- **Missed, medusa (2 sites):** `medusa-cloud-auth.ts:225` and `auth-google/.../google.ts:200`
  call `verifyJwt(...)`, where `const verifyJwt = promisify(jwt.verify)`. A library function
  given another name was not followed.
- **Missed, Ghost (1 site):** `identity-token-service.ts:30` is `sign(claims, privateKey, {
  algorithm: 'RS256' })` with `import { sign } from 'jsonwebtoken'`. Files are skipped unless
  their text contains "jwt", "jose", "jwks", "cookie" or "oidc", and "jsonwebtoken" contains none
  of these. Analysed on its own, the file is read correctly.
- **Wrong class, Ghost (1 site):** `tinybird-service.js:162` is `jwt.sign(payload, adminToken, {
  noTimestamp: true })`. jsonwebtoken signs with HS256 when no algorithm is given, so this is
  HMAC; it was reported as "no algorithm list, depends on the key".
- **Not production, infisical (2 sites):** `sink/oidc-server/main.js` is an OIDC server for local
  development, kept beside docker-compose files for databases. It was reported as an issuer.

## Readings that were not wrong but could be better

- Ghost `contracts/app-contracts/src/identity/*.ts` (4 sites) use `ALGORITHM`, exported once from
  `jws.ts` as `'Ed25519'`. Exported constants are followed across files, but `Ed25519` was not
  on the list of algorithm names, so the four are reported as unreadable.
- Ghost `auth/api-key/admin.ts:223` passes a local `options` built with `Object.assign`. The note
  said "passed in by the caller" because another function in the file has a parameter of that
  name. The site is unreadable either way; the note was wrong.
- medusa's three sites use `jwtPublicKey ?? jwtSecret` as the key and are reported with key
  "secret". Their algorithms are unreadable, which is right.
- strapi's eight session-manager sites default to a constant when configuration sets nothing;
  they are reported as unreadable, which is right, without saying what the default is.
- Ghost `tools/gx/generate-golden-email.ts` is a developer tool. It is HMAC and reported as such.

## After the fixes

Fixed, each with a test in `test/heldout3.test.ts`:

- a function, variable or property through which a project hands out jsonwebtoken's own `sign`
  and `verify` is found first, and calls through it (`crypto.jwt().verify(...)`) are read as
  calls of the library, in files that import nothing themselves,
- `promisify(jwt.verify)`, `jwt.verify.bind(jwt)` and `const v = jwt.verify` give the library
  function another name, and calls under that name are followed,
- a file is no longer skipped when the only trace of a JWT library in it is the word
  "jsonwebtoken",
- `jsonwebtoken.sign` without an algorithm is HMAC (the library signs with HS256 by default),
- `Ed25519`, `Ed448` and `ES256K` are algorithm names when constants are followed across files,
- a local declared without a value is not taken for a parameter of the same name,
- `*.integration-test.ts` and similar suffixes are test code.

With these, all 34 missed sites are reported (31 in infisical, 2 in medusa, 1 in Ghost), the
Ghost signer is HMAC, Ghost's four Ed25519 sites are read, and medusa's verdict is "not ready".
The wrapper fix also brought in nine infisical sites in `*.integration-test.ts` files, which is
how that suffix was noticed. Still reported although not production: the OIDC server under
`sink/` and two seed scripts in infisical.

These four repositories were used to correct the detector, so from here on they are a regression
baseline, not unseen data.
