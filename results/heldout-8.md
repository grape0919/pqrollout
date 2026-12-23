# Eighth check on repositories the detector had never seen (2026-12-24)

Eight public repositories, shallow clones, default settings, no configuration. This is the first
check of a published version: `pqrollout@0.1.0` as installed from npm, before any of the fixes below,
run without a stage and with `--stage accept-new`. Its output was saved, hashed and not looked at until the
labels were written.

**How they were picked.** The next eight on the list made by the rule of the seventh check
(`results/heldout-7.md`), in order of stars.

**Labels** were written by four separate reviewers (Claude subagents), two repositories each, who were
told not to open the tool's repository or its output. One of them listed the directory that held the
output and saw its name, and opened nothing in it. The reviewers are a model, not people. The comparison, and the call on
each disagreement after reading the source again, were made by the same model that wrote the detector.

Counted are sign and verify calls in production JavaScript and TypeScript: no configuration
objects, no library internals.

| repository | commit | calls | right | unreadable, though the repository settles it | missed, no warning | reported, not a call of the product |
|---|---|---|---|---|---|---|
| suitenumerique/docs | 8e4340ec6f | 3 | 3 | 0 | 0 | 0 |
| liketrek/TREK | 2dd4367831 | 7 | 6 | 1 | 0 | 1 |
| Termix-SSH/Termix | fe781f1f18 | 9 | 7 | 0 | 2 | 1 |
| oblien/openship | 7ccddb142f | 11 | 10 | 1 | 0 | 0 |
| advplyr/audiobookshelf | a77c777f79 | 5 | 1 | 0 | 4 | 0 |
| emdash-cms/emdash | 34063a8be8 | 8 | 8 | 0 | 0 | 1 |
| NangoHQ/nango | a897206fbc | 20 | 16 | 0 | 4 | 1 |
| InsForge/InsForge | 5339d7bf80 | 22 | 22 | 0 | 0 | 1 |
| total | | 85 | 73 | 2 | 10 | 5 |

73 of 85 calls (86%) were found and classified correctly. None of the ten missed calls came with a
warning.

## Verdicts and the gate

| repository | what is true | verdict | gate `accept-new` |
|---|---|---|---|
| docs | its own public-key tokens, checked in Python and JavaScript | not ready: right | FAIL: right |
| TREK | its own ES256 tokens for push services; verifies tokens of identity providers | not ready: right | FAIL: right |
| Termix | HMAC only | "could not tell from the code": too cautious | **FAIL: wrong**, there is nothing to migrate |
| openship | its own RS256 tokens; verifies tokens of identity providers | not ready: right | FAIL: right |
| audiobookshelf | HMAC only; openid-client for sign-in | HMAC only: right | not applicable: right |
| emdash | verifies Cloudflare Access, GitHub and Microsoft tokens with RS256 lists; its own ES256 assertions are signed inside a library; Node 22 | not ready: right | FAIL: right, but it holds four verifiers of Cloudflare's tokens to the stage or leaves them unjudged as its own |
| nango | its own EdDSA and ES256 tokens | not ready: right | FAIL: right |
| InsForge | its own RS256 tokens | not ready: right | FAIL: right |

Verdicts: 7 of 8 right, 1 too cautious. Gate: 7 of 8 results right, one false alarm, no false pass as run. Over all
eight checks the verdicts were right the first time for 32 of 43 projects.

### False passes that these projects did not trigger

The missed calls did no harm here because each project had another call that failed the gate, or used only HMAC. Each pattern was
then put into a project of its own, on a Node.js version that has ML-DSA, with a classical public-key verifier and nothing else. **0.1.0 answers "not
applicable" to all five, and exits with 0**:

| pattern | seen in |
|---|---|
| a token taken apart and verified by hand, whose header `alg` is never looked at | nango, for Google Pub/Sub |
| the same with `crypto.verify(null, ...)` | built from the above |
| the check written as `jwtHeaderAlg(token) !== 'EdDSA'`, through a helper of the project | nango |
| jsonwebtoken copied into the project and loaded from `../libs/jsonwebtoken` | audiobookshelf, with HMAC |
| `const jwt = await import('jsonwebtoken')`, then `jwt.default.verify` | Termix, with HMAC |

### The other errors

- TREK tests the header's algorithm with `/^(RS256|...)$/` thirty lines above
  `algorithms: [alg]`; the list was reported as unreadable.
- openship filters a constant list by what the provider advertises and hands it on in an object. Reported as unreadable,
  and still is.
- nango builds a licence whose signature comes from a KMS through a function argument. The signer was not seen.
- Reported though they are not calls of the product: a release script in TREK (`scripts/ci`), a token forger
  in Termix's attack tests (`scripts/hostile`, which caused the wrong verdict and the false alarm), the `alg` member of a private key checked
  on loading (emdash), a header passed to `jwt.sign` as an option (nango) and a look at the header before `jwt.verify`
  (InsForge). The last two repeat a call already in the list.

## Fixed since

In version 0.1.1, each with a test in `test/heldout8.test.ts`:

- **The five patterns above fail the gate.** A hand-written verifier that never looks at `alg` is read by its digest when that names
  the algorithm (`RSA-SHA256`), and is reported as unreadable otherwise.
- A copy of jsonwebtoken or jose under `lib`, `libs`, `vendor` or `third_party` counts as the library. A file of
  that name elsewhere does not: it is more likely a wrapper.
- A JWT header written out next to a signature made elsewhere (`sign(data)` from the caller, `asymmetricSign`,
  `SignCommand`) is a signer.
- `if (!/^(RS256|ES256)$/.test(alg)) return` or `if (!LIST.includes(alg)) throw` above `algorithms: [alg]` is read
  as its list, only when the condition ends the function, sits in the same or an enclosing block, and `alg` is not assigned again.
- `createHmac('sha256')` under a header whose `alg` is a parameter is HS256, when nothing else in the file can sign.
- Key members, options of library calls and a look at the header before a library call are no longer reported as calls of their own.
- Cloudflare Access is a known party when its address is written at the call. In emdash it is not, so
  its verifiers still have to be listed under `external`.

On the 35 repositories of the earlier checks the fixes changed one: backstage's verifier of Cloudflare Access
tokens is now listed as waiting on another party, which is right. (A first version of the KMS rule also reported two
headers in Ghost that only go into an error text; it was narrowed.) No verdict or gate result changed there, and the seven
labelled repositories still match their labels (49 of 49 sites). On the eight of
this check, 84 of the 85 calls are now right, and Termix gets the right verdict and the right gate result (8 of 8). They are no
longer unseen: the next check needs new repositories.

## Still open

- Algorithm lists computed at run time (openship).
- Release and attack tooling under `scripts/` is read as part of the product.
- What the seventh check left open, except for the points above.
- The aim set for 1.0, two checks in a row with no false pass and at least 90% of verdicts right, was
  not met: 88%, and the table of five patterns is reason enough not to claim it.
