# How the checker works, and what it does not see

The installed commands are `pqrollout check`, `pqrollout fleet` and `pqrollout probe`. In a clone of
this repository `npm run detect`, `npm run fleet` and `npm run probe` run the same code from the
TypeScript sources and need Node.js 24.7 or later.

## Reading a project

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
report warns `library-use-not-read` at that line, and the gate fails until the algorithms are declared
under `sites` for that line or `--allow-unjudged` is given (up to 0.1.1 only `--strict` failed on it). Of the misses found in the checks on unseen repositories, this
would have flagged the two largest kinds before they were fixed (infisical's wrapper object and
medusa's `promisify(jwt.verify)`), but not the others: an import the detector did not recognise
at all (`jose/jwt/verify`, `await import('jose')`) or a file it skipped. It covers a library
that was recognised and then used in a way that was not read, nothing more.

A library is recognised through `import`, `require` (also one made with `createRequire`), `import()` with or without
`.then`, `import x = require()`, a name in package.json or deno.json that stands for it
(`"tokens": "npm:jsonwebtoken@9"`), an address (`npm:jose@5`, `https://esm.sh/jose@5`), and a module of the project
that passes it on (`export * from 'jose'`, `module.exports = require('jsonwebtoken')`), found by its relative
path, by the name of a workspace package, or for paths such as `@/lib/jwt` by the end of the path when only one file
fits. The scripts in Vue, Svelte and Astro components are read, and so are commands without an extension that start with
`#!/usr/bin/env node`. Calls the detector does follow are not reported: `promisify`, `bind`,
a plain rename, and a project function or object that only hands out the library's own
`sign`/`verify`, whose callers are read instead.

Call sites are read for jose, jsonwebtoken, passport-jwt, express-jwt, @nestjs/jwt, fast-jwt,
aws-jwt-verify, express-oauth2-jwt-bearer and oidc-provider, and so is the key type of better-auth's
`jwt()` plugin (`jwks.keyPairConfig.alg`, EdDSA when not set). JWTs written by hand with
`node:crypto` or WebCrypto are read too: a header object such as `{ alg: 'RS256', typ: 'JWT' }` in
a file that signs, and in a file that verifies a check such as `header.alg !== 'RS256'`, a `switch`
or a table over algorithm names, or a header schema (`alg: z.literal('RS256')`). A file that takes a
token apart, reads its `alg` and verifies without any of these is reported as unreadable, and so is
one that takes it apart and never looks at `alg`, unless the call names the algorithm (`RSA-SHA256`, `sha256` with
`RSA_PKCS1_PADDING`, WebCrypto's `Ed25519` or ECDSA with its hash). The signature may also be checked with @noble/curves,
tweetnacl, node-forge, elliptic, libsodium or @oslojs/crypto. "Takes a token apart" means a split at the dots into three
parts, or a split, `lastIndexOf('.')` or pattern on something called a token, JWT, JWS or assertion; a verifier that
gets the parts from another file is seen only if it speaks of a signing input or takes something apart itself.
A header written out for a signature made by a KMS or a function argument counts as a signer. A copy of
jsonwebtoken or jose under `lib`, `libs`, `vendor` or `third_party` that a file imports is read as the library; one kept elsewhere is not
recognised.
Since 0.4.0 the calls of hono/jwt, hono/jwk and @fastify/jwt are read: `sign`, `verify`, `verifyWithJwks` and the two
middlewares of hono, also through `Jwt` of `hono/utils/jwt`; for @fastify/jwt the options given to `app.register` and
those of a single `request.jwtVerify`, `reply.jwtSign` or `app.jwt.verify`. A plugin that is registered some other way, or
whose options come from elsewhere, fails the gate until it is declared. Neither library can verify ML-DSA-65
in the versions measured (`results/libraries.node24.md`).
Algorithm names held in an exported constant, constant object or string enum anywhere in the
project (`OAuthSigningAlgorithm.ES256`) are read. Other libraries that sign or verify
tokens themselves (openid-client, google-auth-library, oauth4webapi, firebase-admin, better-auth,
@azure/msal-node, koa-jwt, @elysiajs/jwt and others listed in `src/detect/capabilities.ts`) are
recognised by their import only: the report warns `library-calls-not-read` with the files that
import them, the gate lists them under "not judged", and the verdict says it does not cover them.
Before this, such a library went unnoticed: brocoders/nestjs-boilerplate, which verifies Google ID
tokens with google-auth-library, was reported as "only HMAC" with nothing more. An import of types
only is not counted, whether written `import type` or as names used only in types. A library on
neither list gets the same warning if package.json asks for it and its name contains jwt, jws, jose, oidc or
json-web-token; any other is not seen at all.

Directories named `dist`, `build`, `out`, `coverage`, `vendor`, `node_modules`, `.next`, `.turbo` and `.cache` are skipped
without a word, and so are test files and test directories (`test`, `spec`, `e2e` and the like) unless
`--include-tests` is given.

Only JavaScript and TypeScript are read. A Rust, Go, Python, Java or Kotlin manifest in the repository that
asks for a JWT library such as jsonwebtoken, golang-jwt, PyJWT or java-jwt gets a warning (`jwt-outside-javascript`), the verdict says it
does not cover it, and the gate fails until you say what that code uses:

```json
{ "sites": [{ "file": "services/api/go.mod", "algorithms": ["ES256"], "reason": "internal/auth/token.go" }] }
```

The same declaration, without a `line`, speaks for a file that uses a library whose calls are not read, such as
koa-jwt. It counts as a list of what is accepted; what such code signs with is not checked at `emit-new`.

Code under `examples/` next to a product is named (`example-code-left-out`) but not counted. A directory
with no JavaScript or TypeScript at all fails the gate, so that a wrong path does not look like a pass.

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
such as @tsndr/cloudflare-worker-jwt, depends on none of these and is noticed only by its name.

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

## Stage gate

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
could not be read fails the gate, and so does a use of jsonwebtoken or jose that could not be followed: it may be a verifier that rejects the target, and two projects
in the sixth check passed that way before this was the rule (`results/heldout-6.md`). On the 34 repositories of the first six checks this
turned seven passes into failures: two projects that are not ready (backstage, novu), two that use
HMAC only and need a declaration (nocodb, formbricks), and three whose algorithms are chosen at run
time. Declare the algorithms in use under `sites` in the project file, or pass `--allow-unjudged` (`"allowUnjudged":
true`) to let such sites through while adopting the gate. The rest of what is not judged (another
party's sites, a file over 1 MB, a generated bundle, a verifier with no allowlist before `reject-old`, module settings judged at the
registration, libraries that check another party's tokens) fails only with `--strict`, which counts
everything not judged. HMAC-only projects are reported as not applicable. `fixtures/stages/` holds one small
project per stage and `test/gate.test.ts` checks each against every stage.

### Tokens from or for another party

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

### Project file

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

## Several services together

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

A service named as a verifier in which no verifier of public-key tokens was found (another language, a
library whose calls are not read, HMAC only, only another party's tokens) is shown as "not found" with the
reason, and the group does not reach `accept-new`: nothing is known about it. Check it by hand, declare what it uses in its
own `pq-migration.json`, take it out of the group if it does not verify this issuer's tokens, or pass `--allow-unjudged`.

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

## What a running issuer publishes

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
