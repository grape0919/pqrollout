# Fifth check on repositories the detector had never seen (2026-12-19)

Six public repositories, shallow clones, default settings, no configuration. The detector was run
as it stood at commit a6e4e18, before any of the fixes below. That version already read lockfiles
for the JWT libraries underneath other packages and had the measurements of next-auth, better-auth
and the other libraries added that day. Every reported site and every blind-spot warning was read in
its source context, and a pattern search over non-test files was used to look for calls the
detector did not report. One reviewer, no second opinion.
The reviewer was Claude, the AI model that also wrote the detector; no person has checked its
reading. Commit a6e4e18 is from the history before the first public commit, which is not published, so
that exact version cannot be checked out.

Four repositories were picked first. Unleash turned out to hold no JWT code at all, and AFFiNE
does all of it in Rust, so two more (documenso, formbricks) were added to have enough sites.

| repository | commit | reported | right | wrong class | not production | missed | outside JS/TS |
|---|---|---|---|---|---|---|---|
| parse-community/parse-server | 1ff26b34f3 | 4 | 4 | 0 | 0 | 0 | 0 |
| ToolJet/ToolJet | a06ad00c0e | 12 | 12 | 0 | 0 | 0 | 0 |
| toeverything/AFFiNE | c1e42b63ff | 0 | 0 | 0 | 0 | 0 | 3 |
| Unleash/unleash | 58fa48182c | 0 | 0 | 0 | 0 | 0 | 0 |
| documenso/documenso | 9ffe6f6ddd | 2 | 2 | 0 | 0 | 0 | 0 |
| formbricks/formbricks | 3006cd00f2 | 22 | 21 | 0 | 1 | 2 | 0 |
| total | | 40 | 39 | 0 | 1 | 2 | 3 |

Of the 41 production sites in JavaScript or TypeScript (39 + 2), 39 were found and classified
correctly (95%). The four earlier checks had 18 of 19, 91%, 49% and 85%. One formbricks site is
counted as right although its algorithms were reported as unreadable (see below).

Verdicts: 4 of 6 right (parse-server, ToolJet, Unleash, documenso). formbricks's was wrong and
AFFiNE's was incomplete.

## What went wrong

- **Not production, formbricks (1 site):** `apps/web/integration/oidc-provider.ts:98` signs RS256
  ID tokens for a stand-in OpenID provider that the SSO integration test starts on a loopback
  port. The directory is named `integration`, which is not among the test directory names, and the
  file has no test suffix. Its only importer is `oidc-sign-in.integration.test.ts`. This site made
  formbricks's verdict "not ready", with jsonwebtoken (used only with shared secrets here) as a
  blocker.
- **Missed, formbricks (2 sites):** the better-auth `jwt()` plugin in `modules/auth/lib/auth.ts:221`
  signs the MCP access tokens with its default key type (EdDSA), and `modules/mcp/auth-oauth.ts:274`
  verifies them through `oauthProviderResourceClient().verifyBearerToken` against the JWKS. Both
  are calls the detector does not read. Both were flagged: `library-calls-not-read` named
  better-auth (39 files) and @better-auth/oauth-provider (7 files). This is the first check in which
  the blind-spot warnings caught the misses.
- **Outside JS/TS, AFFiNE (3 sites):** the server does all its token work in a Rust native module
  (`packages/backend/native`, crate `jsonwebtoken` 10): HS256 access tokens built by hand with an
  HMAC, an ES256 client secret for Sign in with Apple, and verification of OpenID ID tokens against
  the provider's JWKS (RS256 to PS512, ES256, ES384). The detector reads only JavaScript and
  TypeScript and said nothing about the Rust code. Its verdict, "readiness is not established"
  because of google-auth-library, was not wrong, but it gave a minor reason and missed the main one.
  jose and jsonwebtoken are in `packages/backend/server/package.json`, and jsonwebtoken is used only
  in a test; the detector reported both as declared but not imported, which is right.

## Readings that were right but could be better

- **External issuer not recognised, parse-server:** the four sites verify ID or access tokens from
  Apple, Google, Facebook and Keycloak with jsonwebtoken and jwks-rsa (RS256). Apple and Google
  were recognised as another party's tokens; Facebook was not, because it is not on the list of
  known issuers, so the accept-new gate held its verifier to the project's stage. Keycloak's
  address comes from configuration, so it stays the project's own, as intended. The verdict, "not
  ready", is right: jsonwebtoken, jwks-rsa and Node.js 20.15 would all fail the day one of these
  providers signs with ML-DSA.
- **Type-only imports counted as uses, ToolJet:** the warning that openid-client's calls are not
  read listed `main.ts` and two files that import only TypeScript types from it (`UserinfoResponse`,
  `ClientMetadata`) without `import type`. `main.ts` sets HTTP options and signs nothing. The real
  OpenID client code is in the enterprise submodule (`server/ee`), which is not public, so the
  warning is right about the library but not about these files.
- **Secret key, unreadable algorithms, formbricks:** `lib/jwt.ts:107` signs with jsonwebtoken and
  `authSecret`, with options passed in by the caller. Its algorithms were reported as unreadable,
  which keeps the repository's verdict open. With a shared secret, jsonwebtoken 9 refuses any
  algorithm other than HS256, HS384 and HS512 (`secretOrPrivateKey must be an asymmetric key`), and
  jose refuses them too, so this can only be HMAC. The same reading applied to nocodb's
  `helpers.ts:16` in the fourth check.

Also seen, not counted as errors:

- ToolJet's verdict, "only HMAC", is right for the public code. It names google-auth-library
  (verifies Google ID tokens for sign-in) and openid-client as not covered.
- documenso decodes ID tokens with arctic's `decodeIdToken`, which checks no signature, after a
  code exchange over TLS. It is neither a signer nor a verifier and was rightly not reported.
- AFFiNE signs licence keys with ES256 and ML-DSA-87 together (`license_v2.rs`, RustCrypto `ml-dsa`).
  These are not JWTs. It is the first repository in these checks that already uses ML-DSA.
- parse-server's Game Center adapter verifies an RSA signature with `crypto.createVerify`; it is not
  a JWT and was rightly not reported.

## After the fixes

Fixed, each with a test in `test/heldout5.test.ts`:

- a file in a directory named like test support (`integration/`, `support/`, `harness/`, `stubs/`,
  `fakes/`) that only test files import is test code. Neither the name nor the imports decide it
  alone: imports are matched by path (relative ones exactly, `@/`, `~/`, `#` and `src/` aliases by
  the end of the path), so an import through a base URL or a workspace name is missed, and a
  production file could look as if only tests import it. Svelte, Vue, Astro and MDX files count as
  importers. A file nothing imports, one named like an entry point, and one its package.json names
  are kept. The files left out this way are listed in an info finding (`test-support-skipped`).
  A file named `*test-utils.*` or `*test-helpers.*` is test code;
- Facebook is a known issuer,
- an import whose names occur only in types (`import { ClientMetadata } from 'openid-client'`)
  is not a use of the library. A name that is never referenced still counts as one,
- a Rust crate whose `[dependencies]` name a JWT crate (jsonwebtoken, josekit, jwt-simple and
  others; not dev or build dependencies) gets a warning (`jwt-outside-javascript`), the verdict says
  it is not covered, and the gate lists it as not judged,
- better-auth's `jwt()` plugin is read as a signer: `jwks.keyPairConfig.alg`, or EdDSA when it is
  not set (the library default, measured on 1.7.31),
- a JWT library that cannot handle ML-DSA is not a blocker in a package where every call of it
  that was read uses a shared secret, even when another library in the same package signs with a
  public key. A call of it whose algorithms could not be read and whose key is named like a secret
  does not make it a blocker either; that call keeps its own warning, which keeps readiness open.

Considered and not done: reading a call as HMAC because its key is named like a secret when its
algorithms come from the caller. Run over the earlier repositories, it turned n8n's JWT node,
directus's JWT operation and strapi's and logto's helpers into HMAC sites. Those take a PEM key
under the same name, and jsonwebtoken reads a string key as a private key before it falls back to
a secret.

With these, the six repositories come out as follows:

| repository | before | after |
|---|---|---|
| parse-server | not ready; Apple and Google waiting on another party | the same, with Facebook also waiting |
| ToolJet | only HMAC; google-auth-library and openid-client (3 files) not covered | the same; openid-client in `main.ts` only |
| AFFiNE | readiness not established (google-auth-library) | the same, and the Rust crate is named as not covered |
| Unleash | no JWT handling | the same |
| documenso | only HMAC | the same |
| formbricks | not ready (the integration test's provider, jsonwebtoken) | readiness not established: the better-auth jwt plugin signs with EdDSA (`auth.ts:221`), `lib/jwt.ts:107` cannot be read, and better-auth's other calls are not covered |

On the 22 earlier repositories no verdict changed except in wording ("the algorithms of some sites
could not be read, or some verifiers have no allowlist" in place of "some verifiers could not be
read or have no allowlist", for backstage and logto). The other changes: Ghost's better-auth `jwt()`
plugin is now reported as an EdDSA signer (`ghost/shared/better-auth/plugins/apps.ts:81`), which is
right; Budibase's google-auth-library warning drops a file that imports `OAuth2Client` as a type
only; and nest (117 files under `integration/`) and n8n (2 files under `evaluations/harness/`) list
files left out as test support, none of which had a JWT site. The gold check still reports all 49
labelled sites and the seven verdicts as labelled.

These six repositories were used to correct the detector, so from here on they are a regression
baseline, not unseen data.
