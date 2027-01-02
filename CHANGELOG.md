# Changelog

What changes in the stable interface (see "What is stable" in the README): commands and flags,
exit codes, the keys of the project files, the fields of the JSON output and the rule ids. Before
1.0, a change that breaks any of them raises the minor version and is listed under **Breaking**.

## 0.4.0

### Added
- The calls of hono/jwt, hono/jwk and @fastify/jwt are read. Up to 0.3.1 every file that used one of them failed the gate
  until its algorithms were declared by hand; a project that uses them with shared secrets now needs no declaration. A
  declaration that is no longer needed is reported and changes nothing. In the versions measured (hono 5.0.8 and
  4.13.28, @fastify/jwt 10.2.10 and 9.1.0) neither library accepts ML-DSA-65.

### Fixed
- **Up to 0.3.1 the gate let these pass without a word:** `Jwt.verify` from `hono/utils/jwt`, hono from jsr
  (`jsr:@hono/hono`) or from an address (`https://esm.sh/hono/jwt`), and hono/jwt or @fastify/jwt handed on by a module of the project
  (`export { verify } from 'hono/jwt'`). If you use one of these, run the check again.
- A public key read from a file into a variable called `secret` (`const secret = readFileSync('./public.pem')`) was taken for a
  shared secret, with any library, and passed. A variable that holds a secret or a public key, depending on a setting, was
  reported as a secret too; the gate result was right there.
- `jwt.sign(...args)` was read as signing with the default algorithm. It is now reported as unreadable.

## 0.3.1

### Fixed
- A project that uses shared secrets only could be called "not ready" because of one `jwt.verify(token, key)` without an
  algorithm list. When nothing else in the project uses public-key tokens and the code does not show what kind of key it is, the
  verdict is now "could not tell"; the gate still fails, until the algorithms are declared or with `--allow-unjudged`.
- Generated bundles and minified files are no longer read as the project's code. They are named (`bundle-not-read`).
- 0.3.0 failed the gate for every file that uses jsrsasign, even when each of its calls had been read.
- The Dockerfile of a mock server (`gcp-mock/Dockerfile`) was counted as the project's runtime.
- Read from now on: an algorithm held in a class field that the file settles, `const { jwtVerify } = await jose()` where `jose` only loads
  the library, and a spread that is written in the call.

### Added
- At a terminal, a line on stderr says how many files are being read when there are more than 2,000.

## 0.3.0

### Breaking
- `fleet` no longer counts a service as ready when no verifier of public-key tokens was found in it. **Up to 0.2.0 it
  did**, for services in another language, without JWT code, with a library whose calls are not read, with HMAC
  only or with verifiers of another party's tokens only, and said that the issuer could switch. The group now stays before
  `accept-new` and the service is listed with the reason (`members[].verifierNotFound`), unless `--allow-unjudged` is given.
- `check --stage` fails on a directory with no JavaScript or TypeScript, where it used to say "not applicable".
- The gate fails on general JWT libraries whose calls are not read (hono/jwt, hono/jwk, @fastify/jwt, @elysiajs/jwt, koa-jwt,
  jwt-simple, jws, jwa, node-jose, jsrsasign, njwt, djwt, oslo and others) and on code in another language that depends on a JWT
  library, until the algorithms are declared or the path is listed under `external`. Both used to need `--strict`.

### Fixed
- The key of a record parsed from a setting (`JSON.parse(process.env.JWT_SECRET).key`) was taken for a shared secret by its name.
- An exported constant that hands on a constant of its own file (`export const SIGNING_ALG = ALG`) is followed.
- Code under `examples/` next to a product no longer decides the verdict and the gate. It is named (`example-code-left-out`).

### Added
- Go, Python, Java and Kotlin manifests that ask for a JWT library are named, as Rust ones were (`jwt-outside-javascript`).
- A declaration under `sites` without a `line` covers a file that uses a library whose calls are not read, and a manifest of another language.
- `gate.publicKeyVerifiers` in the JSON output of `check`: how many verifiers of the project's own public-key tokens were read.

## 0.2.0

### Breaking
- The gate fails on a use of jsonwebtoken or jose that it cannot follow (`library-use-not-read`: `jwt.verify` passed to
  another function, handed out in an object, stored), where it used to list it and pass unless `--strict` was given.
  Declare the algorithms under `sites` for that file and line, or pass `--allow-unjudged`.

### Fixed
- Many ways of writing a verifier that the gate passed without a word (63 of 81 small projects written to try it; see
  `docs/accuracy.md`). **A gate that passed with 0.1.1 may fail now.** Read from now on:
  - jose and jsonwebtoken reached through an inline `require`, `createRequire`, `import().then`, `(await import()).x`,
    `import x = require()`, `x ??= await import()`, destructuring from the module object, `jwt['verify']`, a cast, an
    alias in package.json, `npm:`, `jsr:` and `https:` specifiers, and modules of the project that re-export them;
  - verifiers written by hand that take the token apart in other ways than `split('.')` into three names, use
    `require('crypto')`, or check the signature with @noble/curves, tweetnacl, node-forge and similar;
  - scripts in Vue, Svelte and Astro components, and Node.js commands without a file extension.
- Hand-written verifiers whose call names the algorithm (`Ed25519`, ECDSA with its hash, `RSA_PKCS1_PADDING`) are read
  as such, not as unreadable.

### Added
- hono/jwt, hono/jwk, @elysiajs/jwt, djwt, oslo/jwt, @oslojs/jwt, jwa, passport-azure-ad, express-openid-connect,
  @auth0/nextjs-auth0, @auth/core and @workos-inc/node are named as libraries whose calls are not read, and so is a
  dependency on no list whose name says that it handles JWTs.
- A declaration under `sites` also covers a library use that could not be followed.

## 0.1.1

### Fixed
- Verifiers that 0.1.0 did not see, so that `accept-new` could pass a project that accepts classical tokens only: one
  written by hand that never looks at the header's `alg`, or looks at it through a function such as
  `jwtHeaderAlg(token)`; jsonwebtoken or jose copied into `lib`, `libs`, `vendor` or `third_party`; and
  `jwt.default.verify` after `await import('jsonwebtoken')`. **A gate that passed with 0.1.0 may fail now.**
- Signers whose signature comes from a KMS or a function argument are read when the header is written out.
- `algorithms: [alg]` is read from a condition above it that refuses every other name.
- A hand-written signer that uses `createHmac` under a header with a variable `alg` is HMAC, not unreadable.
- The `alg` member of a key, the header option of a library call and a look at the header before a
  library call are no longer reported as calls of their own.
- Cloudflare Access is recognised as another party when its address is written at the call.

## 0.1.0

The first version on npm, and the first with a stated interface.

### Added
- `pqrollout --version`.
- `schema/`: JSON Schemas for `pq-migration.json`, `pq-fleet.json`, the baseline file and the
  JSON output of `check`, `fleet` and `probe`, shipped in the package.
- `schemaVersion: 1` in the JSON output of all three commands and in baselines written from now on.
- `docs/rules.md`: every rule id, its level and what to do about it.
- `sites` in `pq-migration.json`: algorithms of sites the code does not state, with a reason.
- Sites of JWTs written by hand with `node:crypto` or WebCrypto: `library` is `node:crypto`, `api` is
  `node:crypto (hand-written JWS)`.
- Hand-written verifiers that pick the digest in a `switch` or a table over algorithm names, or check
  the header with a schema (`z.literal`, `z.enum`), are read. One whose list cannot be found is
  reported as unreadable and fails the gate; it was passed over before.
- Hand-written tokens are read in files that contain none of the words the tool used to look for first
  (`jwt`, `jose`, `oidc` and so on). Such a file was skipped, and the gate could pass over it.
- jsonwebtoken options written as a condition are read when both branches agree on the algorithm.
- Algorithm names held in members of exported constant objects and string enums are read.
- `file-too-large`: a source file over 1 MB that names a JWT library is reported and listed as not
  judged. Files of that size were passed over without a word.

### Changed
- When no library or runtime is in the way but some of the project's own verifiers list only
  classical algorithms, the verdict says "not ready" and names them, instead of "no blocker found".
  (Verdict texts are not part of the stable interface; this is listed because it changes the
  answer.)

### Fixed
- Source files, Dockerfiles and lockfiles written to make a pattern match slowly no longer hold the
  tool up: 100 KB could take 12 seconds, growing with the square of the size. So could files that repeat one
  property name tens of thousands of times.
- Code nested too deeply to parse, or a failure of the tool itself, exits with 2 instead of 1, which
  means "conditions not met".

### Breaking
- The stage gate fails on a site of the project's own whose algorithms could not be read, where it
  used to list it as "not judged" and pass unless `--strict` was given. Declare the algorithms
  under `sites`, or pass `--allow-unjudged` (`"allowUnjudged": true`) for the old behaviour. Such
  entries carry `fails: true` in `gate.unverified`; `fleet` members report them as
  `unjudgedFailing` and do not count as ready while they have any.
- `pq-migration.json` and `pq-fleet.json` are checked against their schemas. An unknown key (a
  misspelt setting) or a value of the wrong type now stops the run with exit code 2, where it
  used to be ignored.
- A baseline that does not fit its schema stops the run with exit code 2. Baselines written
  before, which have no `schemaVersion`, are still read.
