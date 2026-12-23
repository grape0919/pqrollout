# Would following callers settle unreadable algorithms? (2026-12-21)

Across the 28 repositories checked so far, the detector reports 50 sites in JavaScript or
TypeScript whose algorithms it could not read. For 22 of them it says where they come from: an
argument of the enclosing function (20) or a field set elsewhere (2). The question was whether a
"one-hop" resolution would settle them: find every production caller of the enclosing function
and read what it passes in that position. Every caller of those 22 sites was read in the
source (tests excluded as callers) by Claude, an AI model, which then re-checked three of the
findings. No person has checked them.

## What the callers pass

| bucket | sites | repositories |
|---|---|---|
| one hop through a function call, named import or `new` settles it | 2 | formbricks `lib/jwt.ts` (its one caller passes no algorithm; HS256), nocodb `jwt.strategy.ts` (built with `algorithms: ['HS256']` set last) |
| a second hop settles it | 0 | each second hop ended in configuration, the database, user input or a key |
| needs calls through an injected instance (`this.jwtService.sign`) | 5 | n8n `JwtService`: `sign` and `verify` are HS256 from a string secret, `signForResource` and `verifyForResource` are ES256 from a constant |
| a type or a default settles it | 3 | backstage `DefaultIdentityClient` (`['ES256']` unless an adopter passes others), nocodb `genJwt` (option type without `algorithm`), novu (`TokenSigningAlgorithm` is `'ES256'` only) |
| not settled from the code | 12 | configuration, stored connector or credential settings, user input, or the key in use |

Of the 12 that the code cannot settle, five have a set bounded by a schema or a type (hoppscotch,
logto's OAuth connector, n8n's webhook credential and trusted sources, Budibase embed SSO), and
four fall back to HS256 when nothing is configured (strapi users-permissions, medusa three times).
Three take the algorithm from a key or a remote JWKS (logto SSO, backstage twice).

## Decision

Caller resolution was not built. One hop would settle 2 of 22 sites, and resolving calls through
injected instances would add 5 more from a single n8n service, at the cost of matching method
names (`sign`, `verify`) that collide with the libraries' own. More than half of the sites take
their algorithm from something outside the code, which no amount of call following reaches.

For those, the project file says what the deployment uses: `"sites"` in `pq-migration.json`, with a
reason (`docs/checker.md`, "Project file"). The report's "algorithms-not-readable" warning and the gate's
"Not judged" list now point there.

Reading schema enums (zod, TypeScript unions, type guards) would bound five of the twelve, but a
bound is not the value in use: n8n's trusted sources allow nine algorithms, and the deployment
picks among them. Not done either.

One reviewer, the model named above, read all the callers.
