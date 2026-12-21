# Comparison with Factory-AI/migrate-post-quantum

Checked 2026-12-15 against commit `167a601` (2026-12-11) of
https://github.com/Factory-AI/migrate-post-quantum.

## What was done

1. Read the skill's scanner (`scan-crypto.cjs`) and its JWT guidance
   (`IDENTITY-AND-SIGNING.md`, `REMEDIATION.md`, `ALGORITHMS.md`).
2. Ran the scanner on `fixtures/sample-app`, a small Node API that verifies JWTs in five common ways
   and keeps an ID token in a cookie.
3. Compared the result with what the harness in this repository measured.

**Not done:** the skill is meant to be driven by an LLM agent, which reads each candidate location and
writes the findings. That part was not run, so this comparison covers the skill's deterministic
pieces and written guidance only. An agent following the skill may well reach some of the conclusions
below by reading code or trying things; whether it does is not reproducible from the repository.

## Scanner result on the sample app

22 candidate locations in 6 of 8 files. Every match is a keyword hit (`jwt`, `jose`, `JWKS`, `rsa`,
`RS256`, library names in `package.json`).

| file | what matters for the migration | scanner |
|---|---|---|
| `src/auth/jwt.strategy.ts` | passport-jwt + jwks-rsa: cannot verify ML-DSA at all | located (keyword) |
| `src/auth/verify-service-token.ts` | jsonwebtoken + jwks-rsa with `algorithms: ['RS256']` | located (keyword) |
| `src/auth/verify-webhook.ts` | `jwt.verify` with no algorithm allowlist | located (keyword), allowlist gap not flagged |
| `src/auth/verify-partner.ts` | jose `^5`: no ML-DSA until 6.1.0 | located (keyword) |
| `src/auth/config.ts` | algorithm list comes from an environment variable | located (keyword) |
| `src/auth/session.ts` | ID token stored in a cookie: ML-DSA-65 will not fit | **not located** (no crypto keyword) |
| `.nvmrc`, `engines` | Node 22: no ML-DSA even with jose v6 | **not located** |

The scanner states this limit itself: a match is "a candidate location, never a finding".

## What the guidance says and does not say

It gives the right general advice: check whether each library and identity provider supports ML-DSA
("a blocker to check, not to assume"), make every verifier accept both keys before switching the
signer, and check header, cookie and URL size limits.

It contains no library- or version-specific facts. Searching the skill's documents for `jwks-rsa`,
`AKP` handling, `4096` as a cookie limit, or a Node version requirement for ML-DSA returns nothing
relevant. So each of these is left for the agent to discover on every run:

| fact measured by this repository's harness | in the skill |
|---|---|
| Publishing an AKP key next to RSA breaks none of 8 tested stacks | no |
| Only jose v6 on Node >= 24 verifies ML-DSA-65 | no |
| jwks-rsa drops AKP keys, so jsonwebtoken, express-jwt and passport-jwt cannot reach "accept both" | no |
| ML-DSA-65 and -87 tokens never fit in one 4,096-byte cookie; ML-DSA-44 only with small claims | no (general warning only) |
| An 8.4 KB token is rejected by default nginx and Apache | no (general warning only) |

## Reading

The two are complementary rather than overlapping. The skill is broad (many languages, vendors,
infrastructure, reports, pull requests) and leans on an LLM for judgement. What it lacks, and what
this project can supply, is a tested compatibility table and deterministic checks that give the same
answer on every run: which verifier stacks can accept the new algorithm on which runtime, where a
token travels in a cookie, and where an allowlist is missing.

The gap is narrow and easy to close. The skill is MIT-licensed and moving fast; nothing stops it from
adding the same table. The durable part is the harness that keeps the table current as libraries
release, not the table itself.
