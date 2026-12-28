# Ninth check on repositories the detector had never seen (2026-12-28)

Eight public repositories, shallow clones, default settings, no configuration, checked with
`pqrollout@0.2.0` as installed from npm: without a stage and with `--stage accept-new`. The output was
saved, hashed and not looked at until the labels of the repository were written.

**How they were picked.** The next eight on the list made by the rule of the seventh check
(`results/heldout-7.md`), in order of stars.

**Labels** were written by four separate reviewers (Claude subagents), two repositories each, who were
told not to open the tool's repository or its output. The reviewers are a model, not people. The comparison, and
the call on each disagreement after reading the source again, were made by the same model that wrote the detector.

nhost was extracted without 206 Go test data files whose names Windows does not allow.

Counted are sign and verify calls in production JavaScript and TypeScript: no configuration
objects, no library internals.

| repository | commit | calls | right | unreadable, though the repository settles it | misread | missed, no warning | reported, not a call of the product |
|---|---|---|---|---|---|---|---|
| convex/convex-backend | 46a4d5d2af | 1 | 0 | 0 | 0 | 1 | 0 |
| plankanban/planka | b899c99ab4 | 2 | 2 | 0 | 0 | 0 | 0 |
| blinkospace/blinko | 328ab1074e | 7 | 7 | 0 | 0 | 0 | 0 |
| open-pencil/open-pencil | 74c606820a | 11 | 9 | 2 | 0 | 0 | 0 |
| keystonejs/keystone | 72a585a259 | 2 | 2 | 0 | 0 | 0 | 2 |
| hiteshchoudhary/apihub | 3163bf09d9 | 6 | 6 | 0 | 0 | 0 | 0 |
| nhost/nhost | 788f263f9a | 1 | 0 | 0 | 1 | 0 | 4 |
| cryptpad/cryptpad | 6d98ed6584 | 0 | 0 | 0 | 0 | 0 | 2 |
| total | | 30 | 26 | 2 | 1 | 1 | 8 |

26 of 30 calls (87%) were found and classified correctly. The missed one is a hand-written HS256 signer in a
directory named `vendor`, which nothing imports.

## Verdicts and the gate

| repository | what is true | verdict | gate `accept-new` |
|---|---|---|---|
| convex | its own ES256 tokens, signed and verified in Rust; the JavaScript only uses openid-client and WorkOS | "readiness is not established", Rust named: right | **NOT APPLICABLE, exit 0: wrong**. The four Rust crates are listed as not judged below it |
| planka | HMAC only | HMAC only: right | not applicable: right |
| blinko | HMAC only | HMAC only: right | not applicable: right |
| open-pencil | its own ES256 tokens | not ready: right | FAIL: right |
| keystone | HMAC only; an example signs with ML-DSA-44 | "no blocker found", because of the example: wrong | **FAIL: wrong**, a false alarm from the example |
| apihub | HMAC only | HMAC only: right | not applicable: right |
| nhost | its own HS or RS tokens, by configuration; most of the token code is Go | not ready: right, **by accident** | FAIL: right, **by accident** |
| cryptpad | one debugging script, HMAC | HMAC only: right | not applicable: right |

Verdicts: 7 of 8 right. Gate: 6 of 8 results right, one false alarm, one pass of a project that is not ready.
Over all nine checks the verdicts were right the first time for 39 of 51 projects.

nhost was right only because of its example projects. The one verifier of the product reads its key with
`JSON.parse(process.env.NHOST_JWT_SECRET).key`; 0.2.0 took it for a shared secret because of the word "secret",
though the same setting holds an RSA public key in nhost's own templates. The Go code was not named at all.

## Found on the way: `fleet` and directories with nothing to read

While the labels were being written we tried what a first-time user might point the tool at. These are not
from the eight repositories.

- **`fleet` counted a verifier it knew nothing about as ready.** Six kinds of service were named as a
  verifier next to a classical issuer: one in Python, one without JWT code, one that only signs, one that uses hono/jwk,
  one that only verifies Google's tokens, one with HMAC only. For all six 0.2.0 said "Every verifier accepts ML-DSA-65. The issuer
  can switch its signing algorithm" and `--stage accept-new` passed. Following that advice could lock users out.
- **`check --stage` passed an empty directory** and one with Python only, so a wrong path in CI looked like a pass.

## Fixed since

In version 0.3.0, each with a test in `test/nothing-read.test.ts` or `test/fleet.test.ts`:

- A service named as a verifier in which no verifier of public-key tokens was found is reported as "not found", with the
  reason, and holds the group back unless `--allow-unjudged` is given; with that flag the advice names it as unknown.
- A directory without JavaScript or TypeScript fails the gate, and the verdict says that nothing was read.
- Go, Python, Java and Kotlin manifests that ask for a JWT library are named, as Rust ones were. They fail the gate until the
  algorithms are declared for that file or the path is listed under `external`. So do general JWT libraries whose
  calls are not read (hono/jwt, @fastify/jwt, jws and others). Libraries that check another party's tokens (Google, Clerk, an identity
  provider) are still only named.
- Code under `examples/` next to a product is named and left out of the verdict and the gate.
- The key of a parsed record is no longer taken for a shared secret by its name, and an exported constant that hands on
  a constant of its own file is followed.

On these eight repositories 29 of the 30 calls are now right, all eight verdicts are right, and no gate result is wrong. They are no
longer unseen: the next check needs new repositories. On the 50 repositories used before, one gate result changed: AFFiNE,
which does its token work in Rust, no longer passes. In novu and suitenumerique/docs, which failed already, uses of
cloudflare-worker-jwt and the Python service are now among the reasons. The seven labelled repositories still match (51 of 51 sites).

## Still open

- Directories named `vendor`, `dist` and the like are still skipped without a word (convex's unused signer).
- Other languages are named by their manifests only: Ruby, PHP, .NET and others are not looked at.
- The aim set for 1.0, two checks in a row with no false pass and at least 90% of verdicts right, was not met: 88%, and one false pass.
