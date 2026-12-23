# Seventh check on repositories the detector had never seen (2026-12-23)

Eight public repositories, shallow clones, default settings, no configuration. The detector was run
as it stood at commit ebea776, before any of the fixes below, both without a stage and with
`--stage accept-new`. Its output was saved and not looked at until the labels were written.

**How they were picked.** Earlier sets had no written rule. This time one was fixed first:
TypeScript and JavaScript repositories on GitHub with one of eight topics (self-hosted, backend,
authentication, cms, oidc, api-gateway, oauth2, collaboration), over 3,000 stars, pushed since June
2026, in order of stars; leaving out those used before, libraries that are not applications,
and repositories over 1 GB; the first eight that declare a JWT library in the `dependencies` of a
package outside tests, examples and templates.

**Labels** were written by four separate reviewers (Claude subagents), two repositories each, who were
told not to open the tool's repository or its output. The reviewers are a model, not people. The
comparison, and the call on each disagreement after reading the source again, were made by the
same model that wrote the detector.

Counted are sign and verify calls in production JavaScript and TypeScript: no configuration
objects, no library internals.

| repository | commit | calls | right | unreadable, though the repository settles it | missed, with a warning | missed, no warning | reported, not production |
|---|---|---|---|---|---|---|---|
| louislam/uptime-kuma | fd85f261cc | 0 | 0 | 0 | 0 | 0 | 0 |
| langfuse/langfuse | 5d0f25560a | 3 | 2 | 1 | 0 | 0 | 0 |
| louislam/dockge | 0329dabb50 | 2 | 2 | 0 | 0 | 0 | 0 |
| different-ai/openwork | ccb3cf5a80 | 15 | 13 | 1 | 1 | 0 | 3 |
| fosrl/pangolin | 54a1d493c8 | 6 | 4 | 1 | 0 | 1 | 0 |
| linkwarden/linkwarden | df7b309f74 | 3 | 3 | 0 | 0 | 0 | 0 |
| ether/etherpad | 8c455e3d11 | 1 | 1 | 0 | 0 | 0 | 0 |
| getmaxun/maxun | ccadb6f243 | 6 | 6 | 0 | 0 | 0 | 0 |
| total | | 36 | 31 | 3 | 1 | 1 | 3 |

31 of 36 calls (86%) were found and classified correctly (95%, 85%, 49%, 91%, 68% and 18 of 19 in
the earlier checks; the sets differ in size and difficulty, so this is not a trend).

## Verdicts and the gate

| repository | what is true | verdict | gate `accept-new` |
|---|---|---|---|
| uptime-kuma | no JWT calls of its own; `web-push` signs ES256 tokens for push services | "readiness is not established" (better-auth and openid-client not read): too cautious | not applicable: right |
| langfuse | its own ES256 tokens, written by hand; next-auth 4 | not ready: right | FAIL: right |
| dockge | HMAC only | HMAC only: right | not applicable: right |
| openwork | its own EdDSA links and MCP tokens; explicit allowlists | not ready: right | FAIL: right, but it also holds two verifiers of other parties' tokens to the stage |
| pangolin | verifies a licence token with RS or ES algorithms only | "no blocker found, readiness is not established": too cautious | FAIL: right **by accident**, see below |
| linkwarden | verifies Apple and Google tokens; pinned to Node 22 | not ready: right | FAIL: right |
| etherpad | its own RS256 tokens from oidc-provider | not ready: right | FAIL: right |
| maxun | HMAC only | HMAC only: right | not applicable: right |

Verdicts: 6 of 8 right, 2 too cautious. Gate: 8 of 8 results right, no false pass as run. Over all
seven checks the verdicts were right the first time for 25 of 35 projects.

### A false pass that was one line away

pangolin checks its licence token by hand (`server/private/license/licenseJwt.ts`): it reads
`header.alg`, picks the digest in `switch (algorithm) { case "RS256": ... }` and calls
`crypto.createVerify`. The detector knew comparisons and `includes` but not a switch, and gave no
warning. The gate failed only because an unrelated HMAC signer could not be read
(`jsonwebtoken.sign(..., test ? { expiresIn } : undefined)`). With that line declared as HS256, as the
tool itself advises, **the gate passed** a project whose own verifier rejects ML-DSA. We count
this as a false pass found, though not as one in the table.

### Other errors

- langfuse checks its header with `z.object({ alg: z.literal("ES256"), typ: z.literal("JWT") })`. The
  schema was read as a signer with an unreadable algorithm; it is the verifier's allowlist.
- openwork configures better-auth's `jwt()` with a function from another file
  (`getDenJwtOptions`), which was not followed, and verifies its own MCP tokens with better-auth's
  `verifyJwsAccessToken`, which is covered only by the general better-auth warning.
- Three signers in openwork's `evals/` directory, which holds its end-to-end tests, were reported as
  production code.
- The tokens of ConductorOne (langfuse), of Microsoft through a per-tenant address and of a
  customer's own provider (openwork), and an assertion signed for Okta (pangolin) were not
  recognised as another party's. The gate is then stricter than it should be until they are listed
  under `external`.
- For linkwarden the gate said that no public-key site had been read right above a list of three that
  belong to Apple and Google.

## Fixed since

Each with a test in `test/heldout7.test.ts`:

- **A switch over algorithm names, or a table keyed by them,** in a file that takes a token apart, reads
  its `alg` and verifies, is that verifier's list.
- **A hand-written verifier whose list cannot be found is reported as unreadable** instead of being passed
  over, so it fails the gate until its algorithms are declared. This is meant for the next pattern
  nobody thought of, not only for these.
- `z.literal`, `z.enum` and valibot's `picklist` on a header's `alg` are read as the verifier's list.
- **A file that never says "jwt" is read too** when it mentions `alg` and signs or verifies. Such a file was
  skipped before parsing, so a hand-written RS256 verifier in it gave "No JWT handling found" and a passing
  gate. None of the 42 repositories showed this; it came up while testing these fixes.
- An `alg` taken out of the header by destructuring or into a constant is followed.
- jsonwebtoken options written as a condition are read when both branches say the same about the
  algorithm.
- The gate says "of the project's own" where it means that.

On the 34 repositories of the earlier checks the fixes changed two, both through the new "reported as unreadable"
rule, and both are real verifiers that the earlier checks had missed:

- novu (`docker/box/src/shared/auth.ts:52`) checks GitHub Actions tokens with WebCrypto after
  `const { alg } = header`; an `alg` taken out this way is now followed as well, so the site reads as RS256, issued by
  GitHub.
- Wiki.js (`frontend/src/tools/jwt.js:71`) has a JWT debugging page that verifies with whatever algorithm the token
  names. It stays unreadable, which is right, and needs a declaration.

No verdict or gate result changed on those 34, and the seven labelled repositories still match their labels (49 of 49 sites).
On the eight repositories of this check, the verdict on pangolin became right (7 of 8), and its gate now fails because of the
licence verifier, with the HMAC line declared or not; 34 of the 36 calls are right. These eight are no longer
unseen: the next check needs new repositories.

## Still open

- Options returned by a function in another file, better-auth's `verifyJwsAccessToken`, and the four parties
  that were not recognised. All of these can be declared in the project file.
- `web-push`, `acme-client` and `@slack/oauth` sign tokens inside themselves and are on no list. The first two
  sign for another party, the third uses HMAC.
- `evals/` stays production code by default: in other projects it can be the product.
- The aim set for 1.0, two checks in a row with no false pass and at least 90% of verdicts right, was
  not met.
