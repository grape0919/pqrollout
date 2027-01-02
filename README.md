# pqrollout

**Can your Node.js services accept post-quantum JWTs yet, and is it safe to take the next step?**

pqrollout reads a JavaScript or TypeScript project and says what stands between its JWT handling and
ML-DSA (FIPS 204, RFC 9964): libraries that reject the new keys, a Node.js version without the
algorithm, verifiers whose allowlist leaves it out. As a CI gate it holds a project to one stage of
the migration at a time.

It is experimental and it makes mistakes ([how many](docs/accuracy.md)). It implements no
cryptography and makes nothing "quantum safe".

```
$ npx pqrollout check . --stage accept-new        (shortened)

VERDICT: Not ready to accept ML-DSA tokens. Resolve the blockers before the issuer changes its signing algorithm.

BLOCKER (5)
  [verifier-cannot-accept-ml-dsa] jsonwebtoken@9.0.3 (declared range)
      Rejects ML-DSA keys ("Unknown key type") even when the key is supplied directly. Measured on 9.0.3.
  [runtime-lacks-ml-dsa] .nvmrc: 22
      Pinned to a Node.js version without ML-DSA in node:crypto (needs 24.7 or later).
  ...

STAGE GATE  accept-new, target ML-DSA-65: FAIL
  I1 [verifier-does-not-accept-target] src/auth/verify-service-token.ts:10
      jsonwebtoken.verify accepts RS256 but not ML-DSA-65. Every verifier has to accept ML-DSA-65 before any issuer signs with it.
  ...
```

That is `fixtures/sample-app` in this repository.

## Try it

In the project to check:

```
npx pqrollout check .                                # what is in the way
npx pqrollout check . --stage accept-new             # gate: exit 1 when the stage is not met
npx pqrollout fleet --issuer services/auth --verifier services/orders
npx pqrollout probe https://issuer.example           # what a running issuer publishes
```

It runs on Node.js 20 or later and depends only on `typescript`. `check` and `fleet` read files, never
run project code and send nothing anywhere; `probe` (and `fleet --issuer-url`) sends two GET
requests to the issuer you name.

## The three stages

A signing key can only change after every verifier accepts the new one, and the old algorithm can
only go once nothing signs with it. pqrollout checks one step at a time:

| stage | what must hold |
|---|---|
| `accept-new` | libraries and runtime can verify the target; every readable public-key verifier lists it; nothing signs with it yet |
| `emit-new` | the above, and every readable public-key signer uses the target |
| `reject-old` | the above, and no verifier lists a classical public-key algorithm or lacks an allowlist |

- A service that uses only shared secrets (HS256) is not affected and is reported as not applicable.
- Tokens of another party (Google, Microsoft, a partner) wait on that party and are listed apart.
- Code of your own that signs or verifies in a way the tool cannot read fails the gate until you declare
  the algorithms or pass `--allow-unjudged`.
- With `--baseline` a project may not slip back.

Settings go in `pq-migration.json`; the smallest useful one is

```json
{ "stage": "accept-new" }
```

The rest is in [docs/checker.md](docs/checker.md), CI examples in [docs/ci.md](docs/ci.md), every
rule in [docs/rules.md](docs/rules.md).

## What the experiments found

Before writing the checker we ran the libraries. Measured on Node 22.24, 24.20 and 26.15, December
2026; versions and method in [docs/findings.md](docs/findings.md).

- **Publishing an ML-DSA key beside the RSA key broke one library of those tested:** node-jose 2.2.0 then
  stops verifying RS256 tokens too. Every other one kept verifying them.
- **Few libraries can verify an ML-DSA-65 token, all of them on Node 24.7 or later only:** jose from
  6.1.0, and openid-client 6 with oauth4webapi from 3.8.0. jsonwebtoken, and with it
  passport-jwt, express-jwt and @nestjs/jwt, cannot, whatever the settings.
- **An ML-DSA-65 token does not fit in a cookie.** With 158 bytes of claims it is 4,693 bytes, against
  618 for RS256 and a browser limit of 4,096.
- **Issuers can start with** jose, oidc-provider (from 9.5.0, not by default) or better-auth.
- **None of ten public issuers** (Google, Microsoft, Apple, GitHub Actions and others) publishes an
  ML-DSA key or advertises the algorithm.

## How far to trust it

It has been run ten times on public projects it had never seen, 59 in all, before being corrected for
them. **The verdict was right the first time for 45 of the 59.** In the latest check
([results/heldout-10.md](results/heldout-10.md), eight projects) version 0.3.0 read 57 of 64 calls correctly and gave six
right verdicts. Its gate let no unready project through and gave two false alarms, both on projects that use shared
secrets only. The check before that found a serious mistake: up to version 0.2.0, `fleet` called services ready that it
knew nothing about. Do not use `fleet` of a version older than 0.3.0.

We also wrote 160 small projects that accept classical tokens only, each in a different way, to find what gets
past the gate. **Version 0.1.1 passed 79 of the first 110 without a word, and 0.3.1 passed 11 of the last 50**, which use
hono, @fastify/jwt or a key file under the name `secret`. Version 0.4.0 fails 152, passes 5 with a
warning (libraries that check another party's tokens) and stays silent on 3 (directories it skips). The tool has been corrected against these
160, so this is no forecast: the next unseen project may have another way ([docs/accuracy.md](docs/accuracy.md)).

**No person has checked the labels behind these numbers.** They were made by Claude, the AI model that also
wrote the tool. Details in [docs/accuracy.md](docs/accuracy.md).

## What it does not see

- Languages other than JavaScript and TypeScript. Rust, Go, Python, Java and Kotlin manifests that ask for a known JWT library
  fail the gate until you declare what that code uses; other languages are passed over without a word.
- What openid-client, google-auth-library, firebase-admin and other libraries that check somebody else's tokens
  verify inside themselves: it names them, **passes them** and does not judge them. `--strict` fails on them.
  General JWT libraries it does not read (koa-jwt, @elysiajs/jwt, jws) fail the gate until you declare them.
- Algorithms set in the environment or a database, unless you declare them.
- Code in directories named `dist`, `build`, `out`, `coverage` or `vendor`, and in test directories (`test`,
  `spec`, `e2e` and the like), which it takes for build output, copies and tests.
- Libraries on neither of its lists whose name does not say JWT, and other repositories that verify your tokens.
- What is deployed: it reads code.

A pass means that no problem was found in what it could read.

## What is stable

These stay compatible within a major version; before 1.0 a change that breaks one of them raises
the minor version and is listed under **Breaking** in `CHANGELOG.md`:

- the commands `check`, `fleet` and `probe` and their flags,
- the exit codes: 0 when conditions are met or do not apply, 1 when they are not, 2 for a usage error,
  input that cannot be read or a failure of the tool ([docs/ci.md](docs/ci.md)),
- the keys of `pq-migration.json`, `pq-fleet.json` and the baseline file, and the fields of the
  `--json` output, all described in `schema/`; fields may be added, and an unknown key in a project
  file is an error,
- the rule ids in [docs/rules.md](docs/rules.md).

Not stable: the text output, the wording of messages and verdicts, and which sites a newer version
finds (it is meant to find more). Match on rule ids and fields, not on text.

CI runs the tests on Linux (x64), Windows (x64) and macOS (arm64): the sources on Node 24 and 26, the
built package on Node 20, 22, 24 and 26.

## Contributing, security, license

A wrong result is the most useful thing to report: [CONTRIBUTING.md](CONTRIBUTING.md). If the tool
says "ready" or its gate passes when the code says otherwise, report it privately:
[SECURITY.md](SECURITY.md). Apache-2.0, see [LICENSE](LICENSE).
