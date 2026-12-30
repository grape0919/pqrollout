# Rules

Every finding, gate violation and probe finding carries a rule id. The ids below are stable: a
rule is not renamed or given another meaning within a major version, and a removed rule is listed
in `CHANGELOG.md`. Messages are for people and may be reworded at any time; match on the id.

Levels in `check`: **blocker** (in the way of the migration), **warning** (needs a look; may be in
the way) and **info**. Several rules lower a blocker to a warning when no public-key site was read
in the package concerned: the same fact is then not in the way.

## check: findings

### Sites

#### `classical-signer`
info. A signer uses a classical public-key algorithm (RS, PS, ES, EdDSA). It has to move to the
target at `emit-new`.

#### `classical-verifier`
info. A verifier accepts only classical public-key algorithms, or verifies against a JWKS with no
algorithm setting of its own. It has to accept the target before `emit-new`.

#### `classical-issuer`
info. An OpenID Provider's enabled ID-token algorithms include no ML-DSA set. Clients can only get
what is listed.

#### `issuer-allows-ml-dsa`
info. An OpenID Provider already lists an ML-DSA set among the ID-token algorithms it may sign with.

#### `accepts-ml-dsa`
info. A verifier or signer already lists an ML-DSA algorithm.

#### `no-algorithm-allowlist`
warning. A verifier has no algorithm list, so what it accepts depends on the key it is given, and
there is no place to add the target or later remove classical algorithms. Add an explicit list.

#### `algorithms-not-readable`
warning. The algorithms are set, but not in a way the detector can read (a caller, configuration,
a field, the key), or a verifier without a list is given a key that may be a shared secret or a public key while nothing else in
the project uses public-key tokens. The message says where they come from when that can be told. The gate lists the
site as not judged. If the value in use is known, declare it under `sites` in `pq-migration.json`.

#### `algorithms-declared`
info. The site's algorithms were taken from `sites` in the project file, with the reason given
there.

#### `declaration-unused`
warning. An entry under `sites` matches no site that was read, usually because the code moved.
Update or remove the entry.

#### `declaration-not-applied`
warning, or info when it agrees with the code. An entry under `sites` names a site whose algorithms
the code states, or one an earlier entry already declared. The entry is ignored.

#### `token-in-cookie`
warning where public-key JWTs were found, otherwise info. A token appears to travel in a cookie.
ML-DSA-65 and ML-DSA-87 tokens do not fit in one 4,096-byte cookie. Matched on names; it may be an
opaque session id.

### Libraries

#### `verifier-cannot-accept-ml-dsa`
blocker where public-key sites were read; warning when the package has no public-key site of its
own, uses the library only with shared secrets, or nothing could be told; info when only HMAC was
found. The JWT library, at the version found, was measured to reject ML-DSA keys or
tokens. Upgrade or replace it before any issuer signs with the target.

#### `verifier-can-accept-ml-dsa`
info. The library, at the version found, was measured to accept ML-DSA.

#### `verifier-untested`
warning. The library is known to the detector but its ML-DSA support has not been measured at the
version found.

#### `library-underneath`
warning when a library underneath cannot handle ML-DSA as measured, otherwise info. An imported
library does its JWT work through another JWT library (from the lockfile).

#### `packages-with-jwt-underneath`
info. Imported packages that depend on a JWT library and may sign or verify tokens in calls the
detector does not read.

#### `library-calls-not-read`
warning. A library that signs or verifies tokens itself is used, and its calls are not read (for
example openid-client, google-auth-library, firebase-admin), or a dependency on no list has a name that
says it handles JWTs. Check those uses by hand. A general JWT library (hono/jwt, @fastify/jwt, jws and the like, or
one known only by its name) fails the gate until the algorithms are declared under `sites` for the file. A library that
checks tokens of another party (google-auth-library, @clerk/backend, openid-client) is listed as not judged
and fails it only with `--strict`.

#### `library-use-not-read`
warning. A signing or verifying function of a recognised library is referred to without being
called in a way the detector reads: handed out in an object, passed to another function, stored.
The calls made through it are not judged, so the gate fails until the algorithms are declared
under `sites` for that file and line, or `--allow-unjudged` is given.

#### `library-declared-unused`
info. A JWT library is declared as a dependency but no import of it was found.

### Runtime

#### `runtime-lacks-ml-dsa`
blocker where public-key sites were read; warning when the pin applies to no package with a
public-key site, or nothing could be told; info when only HMAC was found. The project is
pinned to a Node.js version without ML-DSA in `node:crypto` (it needs 24.7 or later).

#### `runtime-old-elsewhere`
info. A Node.js pin without ML-DSA in a package where no JWT site was read.

#### `runtime-range-allows-old-node`
info. A declared range (`engines`) allows Node.js versions without ML-DSA. A lower bound, not what
runs.

#### `runtime-unknown`
warning, or info when only HMAC was found. Which Node.js version runs in production could not be
told.

### Coverage

#### `test-support-skipped`
info. Files in a test-support directory that only tests import were read as test code and left
out. `--include-tests` reads them.

#### `example-code-left-out`
info. Code under `examples/` or `example/` handles JWTs. When there is other code next to it, it is left out of the
verdict and the gate. Run pqrollout on its directory to check it, name it with `--package`, or count it with
`--include-tests`.

#### `bundle-not-read`
info. A generated bundle or minified file (a name ending in `.min.js`, or more than 50 KB in lines of over 500 characters
on average) names a JWT library or signs or verifies something. It is not read, since it is a copy of code from
elsewhere; the gate lists it as not judged. When there is nothing but such files, they are read.

#### `file-too-large`
warning. A source file over 1 MB names a JWT library. It is not read; the verdict does not cover it
and the gate lists it as not judged. Large files that name no JWT library are passed over without
a finding.

#### `jwt-outside-javascript`
warning. A Rust, Go, Python, Java or Kotlin manifest (`Cargo.toml`, `go.mod`, `pyproject.toml`, `requirements*.txt`,
`Pipfile`, `pom.xml`, `build.gradle`) asks for a JWT library. Only JavaScript and TypeScript are read; the verdict does
not cover that code. The gate fails until the algorithms are declared under `sites` with the manifest as `file`, or
its path is listed under `external`.

## check: gate violations

Reported under `gate.violations` with `--stage`, each tied to an invariant: **I1** compatibility
(nothing produces what a consumer cannot accept), **I2** policy floor (after `reject-old`, nothing
accepts less than the target), **I3** monotonicity (against a baseline, nothing moves backwards).
`verifier-cannot-accept-ml-dsa` and `runtime-lacks-ml-dsa` blockers also appear there, under I1.

#### `verifier-does-not-accept-target`
I1. A verifier's algorithm list does not include the target. Every verifier has to accept it
before any issuer signs with it.

#### `signs-before-stage`
I1. A signer uses the target before `emit-new`, while some verifier may not accept it yet.

#### `signer-still-classical`
I1. At `emit-new` or later, a signer still uses a classical algorithm.

#### `issuer-cannot-sign-target`
I1. At `emit-new` or later, an OpenID Provider's enabled algorithms do not include the target.

#### `verifier-still-accepts-classical`
I2. At `reject-old`, a verifier still accepts a classical public-key algorithm.

#### `verifier-without-allowlist`
I2. At `reject-old`, a verifier has no algorithm list, so it cannot be shown to reject classical
algorithms.

#### `issuer-still-offers-classical`
I2. At `reject-old`, an OpenID Provider still lists a classical algorithm.

#### `target-changed`
I3. The baseline was recorded for another target.

#### `stage-regressed`
I3. The declared stage is earlier than the one in the baseline.

#### `target-removed`
I3. A site that had the target in the baseline no longer has it.

#### `classical-reintroduced`
I3. A verifier now accepts a classical algorithm that the baseline did not list.

## probe: findings

Levels: **problem** (fails `--expect`) and **note**.

#### `akp-key-without-alg`
problem. An ML-DSA (AKP) key has no `alg`. RFC 9964 requires it; verifiers cannot tell the
parameter set.

#### `published-not-advertised`
problem. A target key is in the JWKS but discovery does not list the target for ID tokens.

#### `advertised-not-published`
problem. Discovery lists the target but no target key is in the JWKS.

#### `advertised-without-key`
note. Discovery lists algorithms with no key of that type published.

#### `other-pq-key`
note. An ML-DSA key of another parameter set than the target is published.

#### `key-without-kid`
note. A signing key has no `kid`.

#### `jwks-cache-lifetime`
note. The JWKS response may be cached for the stated time; a new key is not visible to every
verifier until then.

#### `jwks-cache-unstated`
note. The JWKS response states no cache lifetime.
