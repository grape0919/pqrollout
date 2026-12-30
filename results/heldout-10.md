# Tenth check on repositories the detector had never seen (2026-12-30)

Eight public repositories, shallow clones, default settings, no configuration, checked with
`pqrollout@0.3.0` as installed from npm: without a stage and with `--stage accept-new`. The output was
saved, hashed and not looked at until the labels of the repository were written.

**How they were picked.** The next eight on the list made by the rule of the seventh check
(`results/heldout-7.md`), in order of stars.

**Labels** were written by four separate reviewers (Claude subagents), two repositories each, who were
told not to open the tool's repository or its output. The reviewers are a model, not people. The comparison, and
the call on each disagreement after reading the source again, were made by the same model that wrote the detector.

Counted are sign and verify calls in production JavaScript and TypeScript: no configuration
objects, no library internals, and not the calls of a wrapper in the same repository.

| repository | commit | calls | right | unreadable, though the repository settles it | misread | missed, no warning | reported, not a call of the product |
|---|---|---|---|---|---|---|---|
| webiny/webiny-js | 49ac015513 | 7 | 7 | 0 | 0 | 0 | 0 |
| hedgedoc/hedgedoc | 7b93825623 | 1 | 1 | 0 | 0 | 0 | 0 |
| OpenSignLabs/OpenSign | e0b8490506 | 3 | 3 | 0 | 0 | 0 | 0 |
| sandstorm-org/sandstorm | 2b1eb0e901 | 0 | 0 | 0 | 0 | 0 | 0 |
| hexclave/hexclave | 4074ca5d0e | 9 | 7 | 2 | 0 | 0 | 0 |
| oomol-lab/open-connector | 4fa2935207 | 17 | 15 | 2 | 0 | 0 | 0 |
| miroslavpejic85/mirotalk | 2b981c5949 | 18 | 16 | 2 | 0 | 0 | 0 |
| microsoft/FluidFramework | d48bc35c4d | 9 | 8 | 1 | 0 | 0 | 2 |
| total | | 64 | 57 | 7 | 0 | 0 | 2 |

57 of 64 calls (89%) were found and classified correctly. No call was missed without a warning, for the first time in these checks
that count it. Three of FluidFramework's nine calls are in packages meant for local development or testing.

## Verdicts and the gate

| repository | what is true | verdict | gate `accept-new` |
|---|---|---|---|
| webiny | its own ES256 tokens; verifies RS256 tokens of identity providers | not ready: right | FAIL: right |
| hedgedoc | verifies an identity provider's tokens only; openid-client 5 cannot take ML-DSA | not ready: right | FAIL: right |
| OpenSign | HMAC only | HMAC only: right | not applicable: right |
| sandstorm | an identity provider's tokens, inside openid-client | "readiness is not established": right | not applicable, openid-client named: right |
| hexclave | its own ES and RS tokens, by project setting; other parties' tokens | not ready: right | FAIL: right |
| open-connector | its own ES256 tokens; signs and verifies for many services | not ready: right | FAIL: right |
| mirotalk | HMAC only, besides an identity provider's tokens inside a library | "could not tell from the code": too cautious | **FAIL: wrong**, there is nothing to migrate |
| FluidFramework | HMAC only | **"not ready": wrong** | **FAIL: wrong** |

Verdicts: 6 of 8 right. Gate: 6 of 8 results right, two false alarms, no pass of a project that is not ready.
Over all ten checks the verdicts were right the first time for 45 of 59 projects.

## Why two were wrong

- **FluidFramework**, three causes. A generated bundle kept in the repository (`tenant-admin.cjs`, 600 KB on 198 lines) was
  read as the product's code. A `jwt.verify(token, key)` whose key could be a secret or a public key was taken for a public key. And
  files that sign with jsrsasign failed the gate as "not read" although each of their calls had been read; **0.3.0 brought that one in**.
- **mirotalk**: a class keeps its algorithm in a field whose only value is the default of a constructor parameter, `'HS256'`.

hexclave's result was right, but one of the reasons given was not: the Dockerfiles of two mock servers were counted as its runtime.

## Fixed since

Each with a test in `test/heldout10.test.ts`:

- Bundles and minified files are named (`bundle-not-read`) and not read, unless there is nothing else.
- A jsonwebtoken-family verifier without an algorithm list whose key may be a secret counts as not readable when nothing else in the project
  uses public-key tokens. The verdict is then "could not tell" and the gate asks for a declaration, where it used to say "not ready".
- jsrsasign is not reported as unread in a file whose only use of it is `JWS.sign` calls that were read.
- Followed from now on: a field the file settles, a function that only loads the library (`const { jwtVerify } = await jose()`),
  and a spread written in the call (`...(aud ? { audience: aud } : {})`).
- A Dockerfile in a directory named as a mock is not the runtime.

On these eight repositories 62 of the 64 calls are now right, seven of the eight verdicts are right and the gate gives one false alarm,
FluidFramework, which now says what it could not tell. They are no longer unseen: the next check needs new
repositories. On the 58 repositories used before no gate result changed
(34 of them cloned again for this, 31 at the recorded commit; for the three of the first check no commit was recorded, so they were
compared at the current one). nhost's verdict went from "not ready" to "could not tell",
which is what is true: its key is a secret or an RSA public key by configuration.

## Still open

- The detector does not follow a key from one method to another, so FluidFramework needs one declaration to pass.
- The aim set for 1.0, two checks in a row with no false pass and at least 90% of verdicts right, was not met: no false pass, but 75%.
  Both wrong verdicts erred on the side of caution.
