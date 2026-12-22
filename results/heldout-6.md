# Sixth check on repositories the detector had never seen (2026-12-21)

Six public repositories, shallow clones, default settings, no configuration. The detector was run
as it stood at commit ae94764, before any of the fixes below, both without a stage and with
`--stage accept-new`. Commit ae94764 is from the history before the first public commit,
which is not published, so that exact version cannot be checked out.

Two things are new in this check:

- **Independent labels.** The sites were labelled by three separate reviewers (Claude
  subagents), two repositories each, who were told not to open the tool's repository or its output.
  Their labels were then compared with the detector's sites. Where they disagreed, the source was
  read again. The reviewers are a model, not people, so this is a second reading, not an outside
  opinion.
- **Errors by direction.** Every verdict and gate result is marked as right, too cautious (it
  reports a problem that is not there, or cannot decide), or **a false pass** (it lets through a
  project that is not ready). A false pass is the error that matters: `SECURITY.md` treats it as a
  vulnerability.

| repository | commit | production sites | right | unreadable, though the repository settles it | wrong class | not production | missed, with a warning | missed, no warning |
|---|---|---|---|---|---|---|---|---|
| medplum/medplum | e1346ad221 | 11 | 5 | 5 | 0 | 1 | 0 | 1 |
| requarks/wiki | 7c064d4d9e | 5 | 0 | 0 | 0 | 0 | 3 | 2 |
| danny-avila/LibreChat | f445c04b73 | 43 | 35 | 3 | 1 | 0 | 1 | 3 |
| FlowiseAI/Flowise | 9291856d1e | 7 | 6 | 1 | 0 | 0 | 0 | 0 |
| feathersjs/feathers | 8cf71e0184 | 3 | 1 | 2 | 0 | 0 | 0 | 0 |
| redwoodjs/redwood | a7852fb92d | 10 | 7 | 0 | 0 | 0 | 1 | 2 |
| total | | 79 | 54 | 11 | 1 | 1 | 5 | 8 |

Production sites are sign and verify calls in production JavaScript and TypeScript: no
configuration objects, no library internals (google-auth-library, passport-apple, openid-client).
A site whose algorithms come from the caller, configuration or stored data counts as right when the
detector reports it as unreadable, as before. The column "unreadable, though the repository
settles it" holds the sites where a reader of the repository can name the algorithms (a constant in
another package, a default in another file) and the detector could not.

54 of the 79 production sites (68%) were found and classified correctly, the second-lowest of the
six checks (95%, 85%, 49%, 91% and 18 of 19 before). The 8 misses without a warning are a kind
of code the detector did not look for at all: JWTs signed and checked by hand with `node:crypto`.

## Verdicts and the gate

| repository | what is true | verdict | gate `accept-new` |
|---|---|---|---|
| medplum | its own verifiers accept ES256, ES384, RS256 only | "readiness is not established": too cautious | **PASS: false pass** |
| wiki | its own verifier accepts RS256 only | "readiness is not established" (openid-client not read): too cautious | **PASS (not applicable): false pass** |
| LibreChat | jsonwebtoken, jwks-rsa and passport-jwt verify public-key tokens and cannot take ML-DSA | not ready: right | FAIL: right |
| Flowise | an RS256 licence verifier on jsonwebtoken | not ready: right | FAIL: right |
| feathers | own tokens HMAC; Apple's ID tokens verified with jsonwebtoken | not ready: right (a library that cannot follow Apple) | FAIL: right |
| redwood | Auth0, Azure AD, SuperTokens, Clerk and Firebase verifiers on jsonwebtoken and SDKs | not ready: right | FAIL: right, but with an Auth0 verifier wrongly held to the project's stage |

Verdicts: 4 of 6 right, 2 too cautious. **Gate: 4 of 6 right, 2 false passes.** Over all six checks the
verdicts were right the first time for 19 of 27 projects. This check is the first that counted
gate results; the two false passes are the first measured, not necessarily the first that happened.

### The two false passes

- **wiki** signs its API keys as RS256 JWTs with `crypto.sign('RSA-SHA256', ...)` and a header
  object `{ alg: 'RS256', typ: 'JWT' }`, and verifies them with `crypto.verify` after
  `if (header?.alg !== 'RS256') throw` (`backend/helpers/jwt.ts`). No JWT library is involved, so
  the detector found no site, the gate had nothing to apply to and passed. An ML-DSA token would be
  rejected by that check.
- **medplum** verifies its own tokens with
  `jwtVerify(token, getKey, { algorithms: [OAuthSigningAlgorithm.ES256, OAuthSigningAlgorithm.ES384, OAuthSigningAlgorithm.RS256] })`
  (`packages/server/src/oauth/keys.ts:333`). `OAuthSigningAlgorithm` is a constant object in
  another package (`packages/core/src/client.ts:913`), which the detector did not read, so the site
  was "not judged". Without `--strict` a site that is not judged does not fail the gate, and the
  gate passed.

The first is a site the detector did not see. The second is a site it saw and could not read, and
the gate let that through by design. Both kinds are fixed for these patterns below. The design
question behind the second (should a gate pass while an own public-key verifier is not judged?) was
settled after this check; see "The gate default" below.

### Other errors

- LibreChat's passport-jwt strategy with a `secretOrKeyProvider` that returns `JWT_SECRET` was read
  as a JWKS verifier with no allowlist (wrong class).
- redwood's Auth0 verifier takes its JWKS address from `AUTH0_DOMAIN` and was not recognised as
  another party's, so the gate held it to the project's stage. Its Clerk verifiers load
  `@clerk/clerk-sdk-node` with `import()`, a package on no list, and were missed without a warning.
- feathers sets `algorithm: 'HS256'` in its default options (`options.ts:9`) and merges them in
  elsewhere, so its two own sites were unreadable. Flowise's passport-jwt options live in another
  file. LibreChat builds one verifier's options in a helper function (`oidc.ts`). These stay
  unreadable; the project file can declare them.
- medplum's `examples/medplum-demo-bots` signer was reported as production code.

## Fixed since

Each with a test in `test/heldout6.test.ts`:

- **JWS written by hand.** In a file that signs or verifies with `node:crypto` (`sign`, `verify`,
  `createSign`, `createVerify`, `createHmac`, `timingSafeEqual`, `crypto.subtle`), a header object
  with `alg` and `typ: 'JWT'` (or only header members and a JWS algorithm name) is a signing
  site, and a check of `.alg` against algorithm names (`!==`, `===`, `includes`) before verifying is
  a verifying site with that list. Not reported: JWE headers (`alg: 'dir'`), WebAuthn's numeric
  `alg`, jose's own header objects, a header in a file that signs nothing.
- **Members of constant objects and string enums** exported anywhere in the project
  (`OAuthSigningAlgorithm.ES256`) are read like exported constants.
- **A key provider that returns a shared secret** makes a passport-jwt strategy HMAC.
- **Auth0 is recognised by name** (`AUTH0_DOMAIN`), as Google and Apple already were.
- **`@clerk/clerk-sdk-node`** is listed as a library that verifies tokens in calls that are not read.
- **The verdict names classical-only verifiers.** When no library or runtime is in the way but some
  of the project's own verifiers list only classical algorithms, the verdict says "not ready" and
  names them, instead of "no blocker found".

On the 28 repositories of the earlier checks, the fixes changed four results, each checked in the
source:

- n8n (`packages/@n8n/utils/src/client-assertion.ts:46`, an RS256 client assertion), medusa
  (`packages/core/utils/src/license/index.ts:79`, an EdDSA licence check) and novu
  (`playground/nextjs/.../fcm-subscribe-topic.ts:40`, an RS256 Google assertion in a demo app) sign
  or verify JWTs by hand. None of the earlier checks found them either: their pattern searches
  looked for library calls. The novu one is in a playground, not production code; directories such
  as `examples/` and `playground/` are still read, because an example can be the package being
  checked.
- logto's verdict changed from "readiness is not established" to "not ready": its own licence
  verifier (`packages/core/src/license/verify.ts:52`) accepts ES256 only.
- novu's verdict changed from "could not tell" to "readiness is not established", because the
  playground signer is a public-key site.

No other verdict, site or count changed, and the seven labelled repositories still match their
labels (49 of 49 sites).

After the fixes, all six gates fail and all six verdicts are right; 66 of the 79 sites are right,
6 are unreadable (from another file or a helper), 7 are missed with a warning and none without.
These six are no longer unseen: the next check needs new repositories.

## The gate default, changed after this check

The fixes above close these two cases by reading more code. The rule that let medplum through was
changed as well: a site of the project's own whose algorithms could not be read now fails the
gate. Declaring its algorithms under `sites` in the project file, or `--allow-unjudged`, lets it
through. Another party's sites, verifiers with no allowlist before `reject-old`, module settings
and library calls that are not read still fail only with `--strict`.

`--stage accept-new` on all 34 repositories checked so far, before and after the change: 7 results
went from PASS to FAIL, none the other way.

| repository | before | after | what is true |
|---|---|---|---|
| backstage/backstage | PASS | FAIL (7 unreadable) | its own tokens are ES256 and `DefaultIdentityClient` accepts `['ES256']` unless told otherwise: **a false pass before** |
| novuhq/novu | PASS (not applicable) | FAIL (4) | subscriber sessions are verified with an algorithm typed `'ES256'` only: **a false pass before** |
| nocodb/nocodb | PASS (not applicable) | FAIL (2) | HMAC (`algorithms: ['HS256']` set where the strategy is built): a false alarm now, settled by two declarations |
| formbricks/formbricks | PASS | FAIL (1) | HMAC with `AUTH_SECRET`: a false alarm now, settled by one declaration |
| directus/directus | PASS (not applicable) | FAIL (2) | a flow operation that signs and verifies with whatever algorithm the user picks: not in the code |
| immich-app/immich | PASS (not applicable) | FAIL (1) | an OAuth ID-token check whose algorithm comes from the configured provider: not in the code |
| hoppscotch/hoppscotch | PASS (not applicable) | FAIL (1) | a JWT tool whose algorithm the user picks: not in the code |

So the old rule had let four projects of 34 through that are not ready (wiki, medplum, backstage,
novu); the new one stops all four, at the cost of two false alarms that a declaration settles and
three projects whose algorithms are only known at run time.

## Still open

- Library internals (openid-client, google-auth-library, passport-apple, firebase-admin, Clerk) are
  warned about, not judged.
- The labels come from model reviewers, and the comparison and the call on each disagreement were
  made by the same model that changed the detector. No person has checked them.
