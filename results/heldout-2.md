# Second check on repositories the detector had never seen (2026-12-18)

Four public repositories, shallow clones, default settings, no configuration. The detector was run
as it stood at commit 791fa16, before any of the fixes below. Every reported site was read in its
source context, and a pattern search over non-test files (`jwtVerify`, `SignJWT`, `GeneralSign`,
`createRemoteJWKSet`, `jwt.sign(`, `jwt.verify(`, imports of `jose` and `jsonwebtoken`, and so on)
was used to look for calls the detector did not report. One reviewer, no second opinion.
The reviewer was Claude, the AI model that also wrote the detector; no person has checked its
reading. Commit 791fa16 is from the history before the first public commit, which is not published, so
that exact version cannot be checked out.

| repository | commit | reported | right | wrong class | test code | missed |
|---|---|---|---|---|---|---|
| backstage/backstage | de96d6abd6 | 12 | 11 | 1 | 0 | 0 |
| n8n-io/n8n | 986e204da2 | 29 | 27 | 0 | 2 | 1 |
| payloadcms/payload | 8f85f4a63b | 1 | 1 | 0 | 0 | 3 |
| outline/outline | 5ce7328644 | 14 | 14 | 0 | 0 | 0 |
| total | | 56 | 53 | 1 | 2 | 4 |

53 of 56 reported sites were classified correctly. 4 production sites were not reported at all, so
of the 58 production sites that exist (53 + 1 + 4), 53 were found and classified correctly (91%).
The first check on unseen repositories had 18 of 19 right and no missed call; this one is worse.

## What went wrong

- **Missed, payload (3 sites):** `packages/payload/src/auth/jwt.ts:17`,
  `auth/strategies/jwt.ts:46` and `uploads/stagedUpload.ts:252` import from `jose/jwt/sign` and
  `jose/jwt/verify`. Only the bare `jose` specifier was recognised. All three are HMAC, so the
  verdict "HMAC only" was right, but it was reached from one example file out of four sites.
- **Missed, n8n (1 site):** `oauth2-userinfo-identifier.ts:241` takes `jwtVerify` from
  `await import('jose')`. Only static imports and `require` were recognised. This one is a
  public-key verifier without an algorithm list.
- **Test code counted, n8n (2 sites):** `packages/quality/testing/playwright/helpers/jwt-helper.ts`
  signs tokens for end-to-end tests. The path has no `test`, `tests` or `e2e` segment, so it was
  not skipped.
- **Wrong class, backstage (1 site):** `external/legacy.ts:86` calls `jwtVerify(token, context.key)`
  where the key is a shared secret and the code above returns unless the header says HS256. It was
  reported as a public-key verifier without an algorithm list. Reading it right needs the key's
  origin in another function and the check on the decoded header. Not fixed.
- **Wrong verdict, backstage:** "not ready, resolve the blockers". The only blocker was a Node.js
  pin in `contrib/docker/devops/Dockerfile` (16) and `contrib/docker/frontend-with-nginx/` (20),
  contributed examples that do not build the backend. jose is 6.3.1 there. The verdict should
  have been "no blocker found, readiness not established".

Verdicts: 3 of 4 right (outline, payload, n8n), 1 wrong (backstage).

## Readings that were not wrong but could be better

- n8n `jwt.service.ts:68`, `:112`, `:172` sign and verify with the instance's shared secret but
  pass options spread from a parameter, so they are reported as unreadable. A reader sees HMAC.
- backstage `cloudflare-access-provider/helpers.ts:120` and `DefaultIdentityClient.ts:118` verify
  against a `createRemoteJWKSet` result held in a class field; the key is reported as unknown
  instead of JWKS. The class (public-key) is right.
- backstage `issueUserToken.ts:236` is a `GeneralSign`, reported under the name `SignJWT`.
- n8n's Jwt and webhook nodes take either a secret or a PEM key from the user's credentials; the
  key is reported as "secret" or "public-key" from the variable's name. Their algorithms are
  reported as unreadable, which is right.
- n8n signs RS256 tokens for Google, GitHub and Salesforce. These are assertions another party
  verifies, so when they move is not n8n's decision. The three for Google were already listed as
  waiting on Google; the GitHub and Salesforce ones were held to the project's stage, because
  they set `iss` (their own app or client id) and Salesforce was not a known party. (An earlier
  version of this note said external parties were recognised for verifiers only. That was wrong.)
  Fixed later: all five are now listed as signed for another party.

## After the fixes

Fixed, each with a test in `test/heldout2.test.ts`:

- a subpath import belongs to its package (`jose/jwt/verify` is jose),
- a library taken from `await import(...)` is recognised like a static import,
- `testing/`, `playwright/` and `cypress/` directories are test code,
- a Node.js pin under `contrib/`, `examples/`, `docs/`, `.github/`, `.devcontainer/` or a test
  directory counts only for a package that lives in that directory.

With these, the four missed sites are reported, the two test helpers are not, and backstage's
verdict is "no blocker found, readiness not established". The HMAC verifier in backstage is
still read as public-key. The first seven labelled repositories and the three from the first
unseen check give the same results as before the fixes.

A later change (keys reached through a member such as `this.keySet` or `context.key`, the key
of a jose signer from `.sign(key)`, `GeneralSign` under its own name) makes the backstage HMAC
verifier read as HMAC and three of the keys listed above as "unknown" read as JWKS or secret.
The n8n items in that list are unchanged.

These four repositories were used to correct the detector, so from here on they are a regression
baseline like the first seven, not unseen data.
