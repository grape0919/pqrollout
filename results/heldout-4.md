# Fourth check on repositories the detector had never seen (2026-12-19)

Four public repositories, shallow clones, default settings, no configuration. The detector was run
as it stood at commit bc69649, before any of the fixes below. That version already had the two
blind-spot warnings (`library-use-not-read`, `library-calls-not-read`); this check is the first
to measure whether they catch what the detector misses. Every reported site and every such
warning was read in its source context, and a pattern search over non-test files was used to
look for calls the detector did not report. One reviewer, no second opinion.
The reviewer was Claude, the AI model that also wrote the detector; no person has checked its
reading. Commit bc69649 is from the history before the first public commit, which is not published, so
that exact version cannot be checked out.

| repository | commit | reported | right | wrong class | not production | missed |
|---|---|---|---|---|---|---|
| novuhq/novu | 539f372a55 | 10 | 10 | 0 | 0 | 1 |
| nocodb/nocodb | 9ac4c1f68e | 4 | 4 | 0 | 0 | 1 |
| Budibase/budibase | af92a622fe | 9 | 8 | 0 | 1 | 0 |
| calcom/cal.com | ae027bb70e | 9 | 6 | 3 | 0 | 0 |
| total | | 32 | 28 | 3 | 1 | 2 |

Of the 33 production sites that exist (28 + 3 + 2), 28 were found and classified correctly (85%).
The three earlier checks had 18 of 19, 91% and 49%.

Verdicts: 3 of 4 right. cal.com's was wrong: "not ready", while every token it signs or verifies
itself uses a shared secret. Budibase's verdict was right, but one of its two blockers was not.

## What went wrong

- **Wrong class, cal.com (3 sites):** `tokens.service.ts:40`, `oAuthAuthorization.ts:9` and
  `OAuthService.ts:480` verify with `CALENDSO_ENCRYPTION_KEY`, a shared secret, without an
  algorithm list. The key was not recognised as a secret, so the three were reported as
  public-key verifiers without an allowlist, which made jose 4.15.9, jsonwebtoken and
  @nestjs/jwt blockers and the verdict "not ready". In `OAuthService.ts` the key is held in a
  local named `secretKey`; the name was lost because the reading followed the local to
  `process.env.CALENDSO_ENCRYPTION_KEY`.
- **Wrong blocker, Budibase:** `hosting/couchdb/Dockerfile` starts `FROM node:22.23.5-slim` but
  runs CouchDB and its search and query services, no Budibase JavaScript. As a directory without
  sources it was taken to build every service, and Node.js 22 became a blocker for all of them.
  The application image, `hosting/single/Dockerfile`, is on Node.js 26.15.
- **Missed, nocodb (1 site):** `strategies/jwt.strategy.ts` is a NestJS passport-jwt strategy whose
  `super({ ...options })` gets its options from a provider in another file. Only a `super(...)`
  call with `jwtFromRequest` written in it was recognised. The options pin HS256.
- **Missed, novu (1 site):** `enterprise/workers/socket/src/session.ts:57` verifies with
  `@tsndr/cloudflare-worker-jwt`, a library on neither list, with an algorithm passed in.
- **Not production, Budibase (1 site):** `packages/pro/scripts/licenses/generate.ts` is a script
  that signs licence files (RS256). The verifier of those licences is reported and is production.

## Did the blind-spot warnings catch the misses?

No. Neither miss was flagged: the passport-jwt `Strategy` class is not among the functions
`library-use-not-read` watches, and `@tsndr/cloudflare-worker-jwt` is not on any list, so
`library-calls-not-read` cannot know it.

The warnings that did fire:

| repository | warning | right? |
|---|---|---|
| cal.com | next-auth in 72 files | yes; mostly `next-auth/jwt` session tokens, which next-auth encrypts by default rather than signs |
| cal.com | google-auth-library | yes |
| Budibase | google-auth-library, @azure/msal-node | yes |
| Budibase | openid-client in `examples/microfrontend` | the use is real, but it is example code |
| novu | firebase-admin (push notifications) | yes; it signs service-account assertions for Google |
| novu | better-auth in `apps/dashboard` | no: `better-auth/react` and `better-auth/client/plugins` are the browser client, which signs nothing |

Not flagged although it verifies tokens: novu's `apps/human-dashboard` uses `@clerk/nextjs/server`
(17 files) and `@clerk/backend` (2 files), which verify Clerk session tokens. Neither is on the
list.

## Readings that were not wrong but could be better

- novu `novu-tokens.service.ts` signs and verifies with keys whose algorithm comes from the key
  (`algorithmOfKey`); the three sites are unreadable, which is right.
- Budibase `utils.ts` signs and verifies with `env.JWT_SECRET` without an algorithm; both are
  read as HMAC, which is right (jsonwebtoken's default).

## After the fixes

Fixed, each with a test in `test/heldout4.test.ts`:

- a key whose name says it is a shared secret is one, also when the local holding it is read
  from the environment (`const secretKey = process.env.X`), and `encryption key`, `hmac key` and
  `signing secret` in a name count as secret,
- a Dockerfile pins the services only if it installs, copies or runs the project's JavaScript
  (`package*.json`, `npm ci`, `yarn`, a `.js` file, `node <file>`); installing a global tool
  such as pm2 does not count,
- a NestJS class that extends `PassportStrategy(Strategy)` with `Strategy` from passport-jwt is a
  verifier wherever its `super(...)` gets its options from,
- `@tsndr/cloudflare-worker-jwt`, `@clerk/nextjs/server`, `@clerk/express` and `@clerk/fastify` are
  on the list of libraries whose calls are not read, and the browser clients of better-auth and
  next-auth (`/client`, `/react` and similar subpaths) no longer count as uses.

With these, cal.com's verdict is "only HMAC" (with next-auth and google-auth-library named as
not covered), Budibase's CouchDB pin is gone and its verdict rests on the jsonwebtoken blocker
alone, nocodb's strategy is reported (its algorithms unreadable, as they are set in another
file), and novu's worker and Clerk use are reported as not read. Four more sites on the earlier
repositories now read their key as public-key from its name (infisical 2, logto 1, strapi 1);
their class is unchanged. backstage loses an informational Node.js 16 pin from a tooling image
in `contrib/docker/devops`, which installs system packages only.

The blind-spot warnings caught none of this round's misses. What they cover is narrower than
what goes missing; the list of libraries only grows when a check finds one.

These four repositories were used to correct the detector, so from here on they are a regression
baseline, not unseen data.
