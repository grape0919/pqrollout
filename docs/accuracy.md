# How accurate is it

**No person has checked the labels behind any number on this page.** They were made by Claude, the
AI model that also wrote the detector, reading the source of each site; since the sixth check by
separate Claude subagents that did not see the detector's output. Take the figures as the project's own
testing, not as an independent evaluation. Labels made or checked by people are welcome
(`CONTRIBUTING.md`).

## Checks on repositories the detector had never seen

Each row is the first run on a new set, before anything was fixed for it.

| check | projects | production sites found and classified correctly | verdicts right | gate passed a project that is not ready |
|---|---|---|---|---|
| 1 | 3 | 18 of 19 | 2 of 3 | not counted |
| 2 (`results/heldout-2.md`) | 4 | 53 of 58 (91%) | 3 of 4 | not counted |
| 3 (`results/heldout-3.md`) | 4 | 33 of 68 (49%) | 3 of 4 | not counted |
| 4 (`results/heldout-4.md`) | 4 | 28 of 33 (85%) | 3 of 4 | not counted |
| 5 (`results/heldout-5.md`) | 6 | 39 of 41 (95%) | 4 of 6 | not counted |
| 6 (`results/heldout-6.md`) | 6 | 54 of 79 (68%) | 4 of 6 | 2 of 6 |
| 7 (`results/heldout-7.md`) | 8 | 31 of 36 (86%) | 6 of 8 | 0 of 8 (one failed only by accident) |
| 8 (`results/heldout-8.md`), version 0.1.0 | 8 | 73 of 85 (86%) | 7 of 8 | 0 of 8 (but see below) |
| 9 (`results/heldout-9.md`), version 0.2.0 | 8 | 26 of 30 (87%) | 7 of 8 (one by accident) | 1 of 8 |
| 10 (`results/heldout-10.md`), version 0.3.0 | 8 | 57 of 64 (89%) | 6 of 8 | 0 of 8 (two false alarms) |

Together: verdicts right the first time for 45 of 59 projects. The aim for 1.0 is two checks in a row
with no false pass and at least 90% of verdicts right; it has not been met.

## Ways past the gate, tried on purpose

The checks above count what real projects happen to contain. On 2026-12-26 we wrote small projects that accept
classical public-key tokens only, each in a different way, and asked whether `accept-new` lets them through
(`test/ways.cases.ts`; `npm test` runs them). These are not rates for real projects: many of the ways are rare.

| set | projects | version | gate fails | passes, names the file | passes in silence |
|---|---|---|---|---|---|
| first | 81 | 0.1.1 | 10 | 8 | 63 |
| first | 81 | 0.2.0 | 60 | 18 | 3 |
| first | 81 | 0.3.0 | 73 | 5 | 3 |
| second, written after the corrections | 29 | 0.1.1 | 4 | 9 | 16 |
| second | 29 | 0.2.0 before the last fixes | 24 | 2 | 3 |
| second | 29 | 0.2.0 | 27 | 2 | 0 |
| second | 29 | 0.3.0 | 29 | 0 | 0 |
| third, hono and @fastify/jwt, 2027-01-02 | 50 | 0.3.1 | 39 | 0 | 11 |
| third, without one added later | 49 | 0.4.0 before the last fixes | 44 | 0 | 5 |
| third | 50 | 0.4.0 | 50 | 0 | 0 |

The ones that pass by name use a library whose calls are not read; since 0.3.0 only those that check another party's
tokens do. The three that stay silent keep the verifier in `dist`, `vendor` or `spec`. Twenty-six projects that should not fail (shared secrets, webhook signatures, decoding only,
a verifier that is ready) did not. The third set was written when the calls of hono and @fastify/jwt began to be read; 0.3.1
failed 39 of its projects only because it failed every file that imports these libraries, whatever the file did.
All sets were written by Claude, which also wrote the detector, so they show the
ways it thought of. On the 50 public repositories used so far the corrections changed no gate result and no verdict's
meaning; they added four verifiers that had been missed (two in twenty, one each in openwork and audiobookshelf) and no
false one. A first version did report two things wrongly, a webhook check in emdash and a path alias in ToolJet;
both are fixed and tested.

## The first seven repositories, and what each check changed

Every site in the trial on seven repositories (`docs/checker.md`) was read in its source context (`fixtures/gold/public-repos.json`).
`npm run gold -- <directory of clones>` runs the current detector on those repositories, at the
commits the labels were made on, and lists every difference (`results/gold-check.md`). After all
the changes since the labels were made, the detector still reports all 49 sites labelled at first and the
seven verdicts (2026-12-26). It also found two the labelling had missed, both hand-written verifiers in
twenty; they were read in their source and added. A complete clone on 2026-12-30 (the earlier one lacked files) showed two more in twenty, the signer and
verifier of its website package, which makes 53. And `results/detect/` holds its current output. The check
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
- A seventh check (louislam/uptime-kuma, langfuse/langfuse, louislam/dockge, different-ai/openwork,
  fosrl/pangolin, linkwarden/linkwarden, ether/etherpad, getmaxun/maxun; `results/heldout-7.md`) was the
  first picked by a rule written down beforehand. 31 of 36 production calls (86%) were right, six of
  eight verdicts right and two too cautious, and the gate gave the right result for all eight. One of
  those was luck: pangolin's own licence verifier, which picks its digest in a `switch` over the
  algorithm name, was missed without a warning, and the gate failed only over an unrelated HMAC line
  it could not read. Fixed since: such a switch or table is read, header schemas (`z.literal`) too,
  and a hand-written verifier whose list cannot be found is now reported as unreadable, which fails
  the gate, instead of being passed over.
- An eighth check (suitenumerique/docs, liketrek/TREK, Termix-SSH/Termix, oblien/openship,
  advplyr/audiobookshelf, emdash-cms/emdash, NangoHQ/nango, InsForge/InsForge; `results/heldout-8.md`)
  was the first of a published version, 0.1.0. 73 of 85 production calls (86%) were right, seven of eight
  verdicts right and one too cautious; the gate gave one false alarm (Termix, which uses HMAC only) and passed
  no project that is not ready. Ten calls were missed without a warning. Put into projects of their
  own, the patterns behind them, and one built from them, **make the gate of 0.1.0 pass a classical-only verifier
  in five ways**, among them a hand-written verifier that never looks at the header's `alg` and jsonwebtoken
  copied into the project. Fixed in 0.1.1, along with an allowlist written as a condition above the call and
  signatures made by a KMS.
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
