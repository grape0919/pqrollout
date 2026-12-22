# pqrollout

Experimental. Checks whether each step of a cryptographic migration is safe to take, starting with
JWT signing keys in Node.js. It implements no cryptography and makes nothing "quantum safe".

## Using it on a project

```
git clone https://github.com/grape0919/pqrollout.git && cd pqrollout
npm ci
npm run build && npm pack                 # produces pqrollout-0.0.1.tgz
npm install --no-save <path>/pqrollout-0.0.1.tgz    # in the project to check
npx pqrollout check .                    # readiness report
npx pqrollout check . --stage accept-new # gate; exit 1 when not met
npx pqrollout fleet --issuer services/auth --verifier services/orders
npx pqrollout probe https://issuer.example
```

The installed tool is plain JavaScript, runs on Node.js 20 or later and depends only on
`typescript`. It reads source files and never runs project code.
Not published to a registry yet. CI examples: `docs/ci.md`.

`npm run test:dist` builds the package and runs 12 smoke tests against the built files
(`test/dist.smoke.mjs`): the three commands, their exit codes, and `probe` against a local stand-in
issuer. To run them on another runtime: `npx -y node@20 --test test/dist.smoke.mjs`. They pass on
Node 20.20, 22.24, 24.20 and 26.15, on Windows 11 and on Linux (Ubuntu 26.04 under WSL2, x64).

`npm run test:install` goes one step further (`test/install.smoke.mjs`, 7 tests): it packs the
project, installs the tarball into an empty project in a temporary folder, and runs the installed
command there, including through the `pqrollout` link on the path. The install brings in `pqrollout`
and `typescript` and nothing else. It needs network access. Passes on the same four runtimes, on both
systems.

On Linux the 244 source tests also pass (Node 24.20), and the `matrix`, `signers` and `jose-versions`
experiments write result files identical to the ones saved here from Windows. The Linux copy sat in a
folder with an ASCII path; the Windows one has non-ASCII characters in its path.

`.github/workflows/ci.yml` runs the source tests on Node 24 and 26 and the built package on Node 20,
22, 24 and 26, each on Linux (Ubuntu 26.04, x64), Windows (Server 2025, x64) and macOS (26, arm64).
All of them passed on 2026-12-21. The experiments have not been run on macOS, and nothing has been
tried on Linux or Windows on ARM.

### What is stable

These stay compatible within a major version; before 1.0 a change that breaks one of them raises
the minor version and is listed under **Breaking** in `CHANGELOG.md`:

- the commands `check`, `fleet` and `probe` and their flags,
- the exit codes: 1 when what was asked for is not met (`--stage`, `--expect`) or `fleet` finds
  tokens in flight that a verifier cannot verify or a difference between the issuer's code and the
  running issuer, 2 for a usage error, unreadable or invalid
  input, an issuer that could not be read or a failure of the tool itself, 0 otherwise,
- the keys of `pq-migration.json`, `pq-fleet.json` and the baseline file, described by
  `schema/pq-migration.schema.json`, `schema/pq-fleet.schema.json` and
  `schema/pq-baseline.schema.json`; both project files are checked against them, and an unknown
  key or a wrong type stops the run with exit code 2,
- the fields of the `--json` output, described by `schema/check-output.schema.json`,
  `schema/fleet-output.schema.json` and `schema/probe-output.schema.json` and marked with
  `schemaVersion`; fields may be added within a version, so a consumer should ignore fields it
  does not know,
- the rule ids, listed with their levels in `docs/rules.md`.

Not stable: the text output, the wording of messages and verdicts, and which sites a newer
version finds (it is meant to find more). Match on rule ids and fields, not on text. The schemas
ship in the package, so an editor can be pointed at them:
`"$schema": "./node_modules/pqrollout/schema/pq-migration.schema.json"`.

Working from this repository instead, `npm run detect`, `npm run fleet` and `npm run probe` run the
TypeScript sources directly and need Node.js 24.7 or later, as do the experiments and tests below.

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
   only), @fastify/jwt 9.1.0, koa-jwt 4.0.4, jws 4.0.1, jsrsasign 11.1.5, jwt-simple 0.5.6, njwt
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

## Readiness detector (prototype)

```
npm run detect -- <project directory> [--json] [--include-tests]
```

Reads a Node.js project without running it and reports: which JWT libraries it uses and whether the
harness measured them accepting ML-DSA, which Node.js version it is pinned to, every sign/verify
site with the algorithms it allows, verifiers with no allowlist, algorithm lists it could not read,
and tokens that travel in cookies. Syntax-level only (TypeScript compiler API, no type checker).

Trial on seven public repositories (2026-12-15, shallow clones, default settings, no configuration):

| repository | sites | HMAC | public-key | inherited | unreadable | verdict |
|---|---|---|---|---|---|---|
| brocoders/nestjs-boilerplate | 11 | 10 | 0 | 0 | 0 | HMAC only, not affected |
| hagopj13/node-express-boilerplate | 3 | 3 | 0 | 0 | 0 | HMAC only, not affected |
| auth0-samples/auth0-express-api-samples | 2 | 1 | 1 | 0 | 0 | not ready |
| directus/directus | 14 | 12 | 0 | 0 | 2 | undetermined |
| immich-app/immich | 5 | 4 | 0 | 0 | 1 | undetermined |
| twentyhq/twenty | 11 | 1 | 8 | 1 | 1 | not ready |
| nestjs/nest (samples) | 3 | 2 | 0 | 1 | 0 | HMAC only, not affected |

42 of 49 sites (86%) are classified without configuration and 5 of 7 projects get a definite
verdict. Two thirds of the sites (33 of 49) are HMAC with a shared secret, which this migration
does not touch.

The detector also says where it went blind. When the code refers to a signing or verifying
function of jsonwebtoken or jose without calling it in a way it can read (passing `jwt.verify` to
another function, handing it out in an object, storing it, or passing the whole module on), the
report warns `library-use-not-read` at that line, and the gate lists it under "not judged", which
`--strict` counts as a failure. Of the misses found in the checks on unseen repositories, this
would have flagged the two largest kinds before they were fixed (infisical's wrapper object and
medusa's `promisify(jwt.verify)`), but not the others: an import the detector did not recognise
at all (`jose/jwt/verify`, `await import('jose')`) or a file it skipped. It covers a library
that was recognised and then used in a way that was not read, nothing more. Calls the detector does follow are not reported: `promisify`, `bind`,
a plain rename, and a project function or object that only hands out the library's own
`sign`/`verify`, whose callers are read instead.

Call sites are read for jose, jsonwebtoken, passport-jwt, express-jwt, @nestjs/jwt, fast-jwt,
aws-jwt-verify, express-oauth2-jwt-bearer and oidc-provider, and so is the key type of better-auth's
`jwt()` plugin (`jwks.keyPairConfig.alg`, EdDSA when not set). JWTs written by hand with
`node:crypto` or WebCrypto are read too: a header object such as `{ alg: 'RS256', typ: 'JWT' }` in
a file that signs, and a check such as `header.alg !== 'RS256'` in a file that verifies.
Algorithm names held in an exported constant, constant object or string enum anywhere in the
project (`OAuthSigningAlgorithm.ES256`) are read. Other libraries that sign or verify
tokens themselves (openid-client, google-auth-library, oauth4webapi, firebase-admin, better-auth,
@azure/msal-node, koa-jwt, @fastify/jwt and others listed in `src/detect/capabilities.ts`) are
recognised by their import only: the report warns `library-calls-not-read` with the files that
import them, the gate lists them under "not judged", and the verdict says it does not cover them.
Before this, such a library went unnoticed: brocoders/nestjs-boilerplate, which verifies Google ID
tokens with google-auth-library, was reported as "only HMAC" with nothing more. An import of types
only is not counted, whether written `import type` or as names used only in types. A library on
neither list is not seen at all.

Only JavaScript and TypeScript are read. A Rust crate in the repository (often a native addon of a
Node.js service) whose dependencies name a JWT crate such as jsonwebtoken or josekit gets a warning
(`jwt-outside-javascript`), and the verdict says it does not cover it.

The lockfile is also read for what packages depend on (`package-lock.json`, `pnpm-lock.yaml` v9,
`yarn.lock` v1 and berry). For a listed library that was not measured, the report says which JWT
library it works through and at what version (`library-underneath`), and warns when that one cannot
handle ML-DSA. Before they were measured, this said that next-auth 4.24.15 works through jose
4.15.9 and firebase-admin 13.3.0 through jsonwebtoken; the measurements agreed. Where the verifying
dependency is what decides, it is part of the judgement itself: openid-client 6 is judged by the
oauth4webapi version the lockfile gives it (3.8.0 or later can), and without a lockfile entry it is
not judged. On the repositories used here this made openid-client a "can" in immich, n8n and
medusa, and a blocker in infisical and twenty, where it is version 5. Any
other imported package that reaches jose, jsonwebtoken, jws or a similar library within four
steps is listed in one informational finding (`packages-with-jwt-underneath`), leaving out the
project's own workspace packages. That list is long for projects with many integrations (n8n
imports 16 such packages: cloud SDKs that sign service-account assertions, Microsoft Teams and
MCP clients) and is not counted by the gate. A package that implements JWTs itself on WebCrypto,
such as @tsndr/cloudflare-worker-jwt, depends on none of these and is still not seen this way.

When more than one package in the directory handles JWTs, the report adds a BY PACKAGE section with
one verdict each (public-key, HMAC only, or could not be read), and `--json` carries the same list
as `packages`.

With `--stage`, the gate and the exit code judge the directory as a whole, and a "By package" list
under the result says which packages pass, fail or are not applicable (`gateByPackage` in
`--json`). To gate some packages only, name them: `--package packages/api` (repeatable, paths
relative to the directory). The gate then counts that package's call sites, the library blockers of the versions it holds, and the
Node.js pins that apply to it. A baseline written with `--package` records only those packages.

A Node.js pin (`.nvmrc`, `.node-version`, `.tool-versions`, `volta`, a `FROM node:` line) counts
against the packages it applies to: one at or above a package applies to it, and so does one inside
it. A pin inside another package is that package's own business, so a documentation site on
Node 18 does not block the API beside it; it is listed as `runtime-old-elsewhere`. The exception is
a package with no source files, such as a directory of Dockerfiles, which is taken to build the
services beside it and applies to all. Version files inside packages are read, not only the one at
the root. In a Dockerfile, `${NODE_VERSION}` is filled in from an `ARG NODE_VERSION=...` default in
the same file; a value passed at build time is not known. A workspace member checked on its own is
held to the version files at the workspace root. Which Dockerfile builds which service is inferred
from where the file sits, not from what it copies. A Dockerfile counts only if it installs,
copies or runs the project's JavaScript (`package*.json`, `npm ci`, `yarn`, a `.js` file,
`node <file>`): an image that only starts from `node:` to run something else, such as a database,
is left out.

A library that cannot handle ML-DSA counts as a blocker only where a package that uses it has a
public-key site. jsonwebtoken in a service that only signs with a shared secret is reported as a
warning, not a blocker, even when another package in the repository verifies public-key tokens.
On the ten public repositories used here this changed no result; the case is covered by a test.

Library versions are resolved per package, from the package outwards: its own `package.json`,
lockfile and `node_modules`, then each parent directory up to the one being checked. If the checked
directory is itself a member of a workspace, the workspace's lockfile above it is read as well, so
`pqrollout check packages/api` and `fleet --verifier packages/api` see the locked versions. Only
the nearest lockfile above is considered, and only if it lists the directory as a member (an npm
workspace entry, a pnpm importer, a yarn workspace entry or a `workspaces` pattern); a lockfile
that belongs to an enclosing but unrelated project is ignored. The report says when this happened
(`summary.workspaceRoot` in `--json`). Call sites and Dockerfiles above the checked directory are
not read. It reads
`package-lock.json` (including a version nested under a workspace), `yarn.lock` (the entry for the
range the package declares) and `pnpm-lock.yaml` (the package's own importer block). When packages
hold different versions of a library, each version gets its own finding and names its packages
(`jose@5.10.0 (lockfile) in packages/api`), so one package on an old version is a blocker even when
the others are current. A dependency taken from a git commit, a URL or a workspace link has no
version to read and is reported as "version not found". If a lockfile holds several versions and
does not say which one the package gets, the declared range is used instead.

Before this, one version per library was taken for the whole directory, from whichever
`package.json` was read first and the first match in the lockfile. That gave wrong answers on three
of the repositories used here, all corrected now: logto was reported as blocked by jose 5.9.6, which
is only a transitive dependency there (every package that imports jose gets 6.2.3); logto's
oidc-provider was reported as 9.5.0, which is the version of `@types/oidc-provider` (the library is
a fork pinned to a git commit, so its version is not known); and directus and immich showed
jsonwebtoken 9.0.10, the version of `@types/jsonwebtoken` (the library is 9.0.3). With the jose
blocker gone, logto's verdict changes from "not ready" to "no blocker found, readiness not
established"; it still fails the accept-new gate on a verifier that does not list the target.

### Stage gate

```
npm run detect -- <dir> --stage accept-new|emit-new|reject-old [--target ML-DSA-65] [--strict | --allow-unjudged]
                        [--baseline <file>] [--write-baseline <file>]
```

Exit code 1 when the project does not meet the conditions of the stage, 2 on a usage error.

| stage | what must hold |
|---|---|
| accept-new | libraries and runtime can verify the target; every readable public-key verifier lists it; nothing signs with it yet |
| emit-new | the above, and every readable public-key signer uses the target |
| reject-old | the above, and no verifier lists a classical public-key algorithm or lacks an allowlist |

An issuer built on `oidc-provider` is read from `new Provider(issuer, configuration)` as two things:
the set it may sign ID tokens with (`enabledJWA.idTokenSigningAlgValues`, or the library default)
and what it signs with when a client asks for nothing else
(`clientDefaults.id_token_signed_response_alg`, default RS256). Listing the target in the set early
is allowed, since nothing is signed with it yet. From emit-new the set has to contain the target
and the default has to be the target; at reject-old the set may contain nothing classical.
Not read: per-client settings, access-token signing (`jwt.sign.alg` of a resource server), and
which keys are loaded. The library defaults are the same from 9.0.0 to 9.16.1. A project on a
release before 9.5.0 is reported as unable to issue ML-DSA; a declared range that merely starts
below 9.5.0 is reported as unknown, since the installed version may be newer. On logto this reads the enabled
set correctly (RS256, PS256, ES256, ES384, ES512) and reports the default as unreadable, which is
right: logto derives it from the tenant's key.

- I1 compatibility: no producer emits what a consumer cannot accept.
- I2 policy floor: after reject-old nothing accepts less than the target.
- I3 monotonicity: with `--baseline`, the declared stage may not go back, a site that had the
  target may not lose it, and a verifier may not regain a classical algorithm. `--write-baseline`
  records the current state only when the gate passes.

What the gate cannot judge is listed as "not judged". A site of the project's own whose algorithms
could not be read fails the gate: it may be a verifier that rejects the target, and two projects
in the sixth check passed that way before this was the rule (`results/heldout-6.md`). On the 34 repositories checked so far this
turned seven passes into failures: two projects that are not ready (backstage, novu), two that use
HMAC only and need a declaration (nocodb, formbricks), and three whose algorithms are chosen at run
time. Declare the algorithms in use under `sites` in the project file, or pass `--allow-unjudged` (`"allowUnjudged":
true`) to let such sites through while adopting the gate. The rest of what is not judged (another
party's sites, a file over 1 MB, a verifier with no allowlist before `reject-old`, module settings judged at the
registration, library calls that are not read, Rust) fails only with `--strict`, which counts
everything not judged. HMAC-only projects are reported as not applicable. `fixtures/stages/` holds one small
project per stage and `test/gate.test.ts` checks each against every stage.

#### Tokens from or for another party

A verifier of someone else's tokens (Google, Microsoft, a partner) can only change when that issuer
does. The same holds for a signer whose token another party verifies, such as a service-account
or GitHub App assertion: the receiver decides which algorithm it takes. Such sites are listed
under "waiting on another party", as "issued by" or "signed for" that party, and are not held to
the project's stage; the library and runtime checks still apply to them.

They are recognised without configuration from the issuer named in the call (a URL, or a constant
such as `GOOGLE_TOKEN_ISSUERS`) and from URLs at the call. The file path is never used: a site
wrongly taken for external would escape the gate. On twentyhq/twenty this recognised the three
Google and Microsoft Teams verifiers and missed one signer that addresses Google only through
imported constants.

A signer's own `iss` is its client or app id and is not used. A signer counts as external when a
URL at the call, or every URL in its file, belongs to one known party. On n8n-io/n8n this
recognises the five signers for Google, GitHub and Salesforce; before, the GitHub and Salesforce
ones were held to the project's stage because they set `iss`. A signer for a party that is not on
the built-in list, or in a file that also names other hosts, still needs the project file.

#### Project file

`pq-migration.json` in the project root (or `--config <file>`); flags override it.

```json
{
  "stage": "accept-new",
  "target": "ML-DSA-65",
  "strict": false,
  "baseline": "pq-baseline.json",
  "external": [{ "name": "Partner", "paths": ["src/partners/**"] }],
  "internal": ["src/auth/**"],
  "sites": [
    {
      "file": "src/auth/tokens.ts",
      "line": 42,
      "api": "jsonwebtoken.verify",
      "algorithms": ["HS256"],
      "reason": "JWT_ALGORITHM is HS256 in every environment (deploy/values.yaml)"
    }
  ]
}
```

With a stage in the file, `npm run detect -- .` is the whole CI step.

`sites` is for sites whose algorithms the code does not state: they come from a caller, from
configuration or from the environment, and the report says "algorithms-not-readable". Each entry
names the file (as the report prints it, relative to the project directory), optionally a line and
an API, the algorithms in use, and a reason, which is required. Without `line` or `api` it applies
to every such site in the file. Declared sites are then judged like written ones: an RS256 verifier
fails `accept-new` whether the code says RS256 or the project file does. The report marks each one
(`algorithms-declared`), JSON sites carry `declared` with the reason, and the gate lists them under
"Judged on algorithms from the project file". The code wins where it states its algorithms
(`declaration-not-applied`), and an entry that matches no site, because the code moved or the line
changed, is reported (`declaration-unused`) rather than kept silently. A malformed entry stops the
run with exit code 2. A declaration describes one deployment; it does not change what the code
would do with other settings.

Limits:

- One stage for the whole project. Several issuers of its own, each at a different stage, are not
  modelled yet.
- It reads one repository. Whether every *other* service that verifies these tokens is ready is
  not known to it.
- It checks what the code says, not what is deployed.

### Several services together

```
npm run fleet -- --issuer <dir> --verifier <dir> [--verifier <dir> ...] [--stage <stage>] [--strict | --allow-unjudged] [--json]
npm run fleet -- --config pq-fleet.json
```

```json
{ "target": "ML-DSA-65", "issuer": "services/auth", "verifiers": ["services/orders", "services/billing"] }
```

Reads one issuing service and the services that verify its tokens, and reports the stage the
group has reached, what blocks the next step, and whether it is already broken:

- the issuer signs with the target while some verifier cannot accept it, or
- a verifier accepts only the target while the issuer still signs with a classical algorithm.

A broken state exits 1 even when no stage is required. `test/fleet.test.ts` covers both broken
states and each stage.

`--issuer-url <url>` (or `"issuerUrl"` in the file) also reads what the running issuer publishes,
using the probe described below:

- It can stand in for `--issuer` when the issuer's code is not at hand (a hosted identity
  provider, or a server library whose signing the detector cannot read). Published keys settle
  what is signed only at the two ends: classical keys only, or target keys only.
- With both, code and deployment are compared. Code that signs with the target while the running
  issuer publishes no target key is a MISMATCH and exits 1, and the group is not counted as having
  reached emit-new.
- The next-step advice uses the JWKS cache lifetime the issuer states: publish the key, wait that
  long, then switch.

Limits: the services are whatever you list, so a verifier you forget is not checked. An issuer
built on `oidc-provider` is read only when its configuration is written in the file that creates
the provider; logto takes its signing algorithm from the tenant's key at run time, so it still
shows "not read" and the group cannot be shown to reach emit-new. Deployed versions of the *verifying* services are not consulted, so one whose main branch is
ready but whose running release is not will look ready.

### What a running issuer publishes

```
npm run probe -- <issuer URL> [--target ML-DSA-65] [--expect classical|published|advertised|target-only] [--json]
npm run probe -- <JWKS URL> --jwks
```

Sends two unauthenticated GET requests (the discovery document, then the JWKS it names) and
reports the signing keys, the advertised ID token algorithms and the state they amount to:
classical only, target key published, published and advertised, or target only. It flags a key
that is published but not advertised (what `oidc-provider` does until the algorithm is enabled),
an algorithm advertised with no key, an AKP key without `alg`, and how long the JWKS may be
cached. With `--expect` the exit code is 1 when the issuer is not in that state.

`test/probe.test.ts` runs it against a real `oidc-provider` on localhost in both configurations.

Ten public issuers on 2026-12-16 (`results/probe/`): Google, Microsoft, Apple, GitHub Actions,
GitLab, Salesforce, PayPal, Twitch, JumpCloud and Logto Cloud all publish classical keys only
(RSA; Logto ES384; PayPal also EC and OKP), and none advertises ML-DSA. Stated JWKS cache
lifetimes ranged from 0 to 86,400 seconds; three stated none.

It shows what is published, not what is signed: a token is never requested.

### How accurate is it

**No person has checked the labels behind any number in this section.** They were made by Claude, the
AI model that also wrote the detector, reading the source of each site; in the sixth check by separate
Claude subagents that did not see the detector's output. Take the figures as the project's own
testing, not as an independent evaluation. Labels made or checked by people are welcome
(`CONTRIBUTING.md`).

Every site above was read in its source context (`fixtures/gold/public-repos.json`).
`npm run gold -- <directory of clones>` runs the current detector on those repositories, at the
commits the labels were made on, and lists every difference (`results/gold-check.md`). After all
the changes since the labels were made, the detector still reports all 49 sites, the counts and the
seven verdicts as labelled (2026-12-18), and `results/detect/` holds its current output. The check
needs the clones, so it is not part of `npm test`.

- The first version of the detector got 9 of 47 labels wrong, missed 3 production sites, counted an
  end-to-end test server as production code, and gave the wrong verdict for 3 of the 7 projects.
  Those are fixed, and each pattern has a test in `test/`.
- Because the detector was corrected against these seven, they are a regression baseline, not a
  measure of accuracy. Three repositories it had never seen were checked afterwards
  (logto-io/logto, hoppscotch/hoppscotch, gothinkster/node-express-realworld-example-app):
  18 of 19 reported sites were labelled correctly, one was a test helper that should have been
  skipped, and a pattern search found no missed call. Two of three verdicts were right; the third
  was "undetermined" for hoppscotch, whose backend uses HMAC only. The cause was not a misread
  site: a separate package generates JWTs for the tool's users with an algorithm the caller picks,
  and one verdict covered both. The report now also gives a verdict per package (nearest
  `package.json`): the backend comes out as HMAC only and the other package as unreadable. The
  repository-wide verdict is still "undetermined". This change was made after seeing that
  repository, so it no longer counts as unseen.
- A second check on four more unseen repositories (backstage/backstage, n8n-io/n8n,
  payloadcms/payload, outline/outline; `results/heldout-2.md`) went worse. Of 56 reported sites 53
  were classified correctly, 2 were test helpers that should have been skipped and 1 was an HMAC
  verifier read as public-key. 4 production sites were missed: three import jose by subpath
  (`jose/jwt/verify`) and one takes it from `await import('jose')`. So 53 of the 58 production
  sites (91%) were found and classified correctly. One of four verdicts was wrong: backstage came
  out as "not ready" because of Node.js 16 and 20 in contributed example Dockerfiles.
  Fixed since, each with a test in `test/heldout2.test.ts`: subpath and dynamic imports are
  recognised, `testing/`, `playwright/` and `cypress/` directories count as test code, and a
  Node.js pin under `contrib/`, `examples/`, `docs/`, `.github/`, `.devcontainer/` or a test
  directory no longer counts against a service elsewhere. These four are no longer unseen either.
- Fixed after that, from the same check: a key reached through a member (`this.keySet`,
  `context.key`) is classified by what the same file stores under that name or by the field's
  declared type, when every such place agrees; the key of a jose signer is read from `.sign(key)`
  on the same chain; `GeneralSign` and `CompactSign` are reported under their own names; and
  `EncryptJWT` and the `*Encrypt` classes (JWE) are no longer reported as signers. This makes the
  backstage HMAC verifier read as HMAC. Member names are matched by name only, across the whole
  file, with no notion of which object they belong to.
- A third check on four more unseen repositories (strapi/strapi, medusajs/medusa,
  Infisical/infisical, TryGhost/Ghost; `results/heldout-3.md`) went worst of all: 33 of the 68
  production sites (49%) were found and classified correctly. infisical reaches jsonwebtoken only
  through its own `crypto.jwt()`, and 31 of its sites were missed; medusa wraps `jwt.verify` in
  `promisify`; one Ghost file was skipped because "jsonwebtoken" does not contain "jwt". One of
  four verdicts was wrong (medusa). Fixed since, each with a test in `test/heldout3.test.ts`:
  calls through a project function or object that hands out the library's own `sign`/`verify`
  are read as library calls; `promisify`, `bind` and plain renaming are followed; `jsonwebtoken.sign`
  without an algorithm is HS256; `Ed25519`, `Ed448` and `ES256K` are algorithm names; and
  `*.integration-test.ts` is test code. After the fixes all 34 missed sites are reported. These
  four are no longer unseen either, and the next check needs new repositories again.
- A fourth check (novuhq/novu, nocodb/nocodb, Budibase/budibase, calcom/cal.com;
  `results/heldout-4.md`): 28 of 33 production sites (85%) found and classified correctly, one of
  four verdicts wrong (cal.com, where three shared-secret verifiers were read as public-key). The
  two blind-spot warnings were in place for this check and caught neither miss: one was a
  library on no list, the other a passport-jwt strategy whose options come from another file.
  Both are fixed now, along with the cal.com keys and a Budibase blocker taken from a database
  image built on node.
- A fifth check (parse-community/parse-server, ToolJet/ToolJet, toeverything/AFFiNE,
  Unleash/unleash, documenso/documenso, formbricks/formbricks; `results/heldout-5.md`): 39 of 41
  production sites in JavaScript or TypeScript (95%) found and classified correctly, one test
  helper reported as production, four of six verdicts right. formbricks came out "not ready"
  because of a stand-in identity provider that only an integration test uses, in a directory named
  `integration/`. AFFiNE does all its token work in a Rust native module, which the detector did
  not mention. The two missed sites, in formbricks, are better-auth calls, and the blind-spot
  warning named better-auth: the first check in which those warnings caught the misses. Fixed
  since: a file in a directory named like test support that only tests import is test code, Rust
  JWT crates are named, Facebook is a known issuer, names imported only for types are not uses,
  better-auth's `jwt()` plugin is read, and a library used only with shared secrets is not a
  blocker beside another library's public-key signer. AFFiNE is also the first of these
  repositories that already uses ML-DSA: it signs licence keys with ES256 and ML-DSA-87 together
  (not JWTs).
- A sixth check (medplum/medplum, requarks/wiki, danny-avila/LibreChat, FlowiseAI/Flowise,
  feathersjs/feathers, redwoodjs/redwood; `results/heldout-6.md`) was the first labelled by
  reviewers who did not see the detector's output (Claude subagents, not people) and the first to
  count gate results. 54 of 79 production sites (68%) were found and classified correctly; 8 were
  missed with no warning, all JWTs signed or checked by hand with `node:crypto`. Four of six
  verdicts were right and two too cautious. **The `accept-new` gate passed two projects that are not
  ready**: wiki, whose hand-written RS256 verifier was not seen, and medplum, whose verifier's
  algorithm list names constants from another package and was "not judged", which does not fail
  the gate without `--strict`. Fixed since: hand-written JWS, members of constant objects and
  enums, a passport-jwt key provider that returns a secret, Auth0 named by `AUTH0_DOMAIN`,
  `@clerk/clerk-sdk-node`, and a verdict that names the project's own classical-only verifiers.
  Over the six checks, verdicts were right the first time for 19 of 27 projects.
- When the algorithms are not written at the call, the report says where they come from, if that
  can be told from the same file: the key in use (`alg: key.alg`), configuration, an argument of
  the enclosing function (also through a spread or a destructured local), or a field of the
  object. The site is still not judged; the note says what to look at. A signer that takes `alg`
  from its key changes with the key, not with the code. Across the fourteen repositories used so
  far, 16 of the 28 unreadable sites get such a note (12 caller, 3 key, 1 field); the other 12
  come out of a call or another file. Following the callers would not help much: of the 22 sites
  whose algorithms come from a caller or a field (all 28 repositories, 2026-12-21), one hop settles
  2 and more than half take their algorithm from configuration, stored settings, user input or a
  key (`results/caller-resolution.md`). Where the value in use is known, declare it in the project
  file instead.
- Known blind spots: other OIDC server libraries and identity servers, configuration that
  lives in another file or in the environment, wrapper libraries not in the capability list, and
  code in any language other than JavaScript and TypeScript. Since the sixth check, a site of the
  project's own that could not be read fails the gate by default; a site the detector does not see
  at all still cannot (that is how wiki passed).
  A source file over 1 MB is not read either: one that names a JWT library is reported
  (`file-too-large`) and listed as not judged, any other is passed over without a word.

## License

Apache-2.0, see `LICENSE`. How to report a wrong result: `CONTRIBUTING.md`. Security reports: `SECURITY.md`.
