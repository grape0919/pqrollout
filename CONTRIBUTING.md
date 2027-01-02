# Contributing

pqrollout is experimental and small. Reports of wrong results are the most useful contribution.

## Reporting a wrong result

If `pqrollout check` misreads a project (a sign or verify call it missed, an algorithm list it read
wrongly, a library version it got wrong, a verdict that does not match the code), open an issue
(the "Wrong result" form asks for these):

- the command you ran and its output (`--json` if you can),
- the smallest piece of source that shows the problem, or a link to a public repository and commit,
- what the right answer is and how you know.

One kind goes elsewhere: if the tool says a project is ready, or its gate passes, when the code it read
shows otherwise, report it privately as `SECURITY.md` describes. Someone may be relying on that pass.
When in doubt, report it privately.

Every misread that was fixed so far has a test in `test/`. A fix without one will be asked for one.

## Working on the code

Node.js 24.7 or later is needed to run the sources and tests; the built package runs on 20 or later.

```
npm ci
npm run typecheck
npm test                 # source tests
npm run test:dist        # builds, then runs the built package
npm run test:install     # packs, installs into an empty project, runs it there (needs network)
```

- The detector reads syntax only. It does not run or type-check the project it reads, and it should
  stay that way: a result has to be explainable by pointing at a line.
- A claim about what a library or runtime can do goes in `src/detect/capabilities.ts` only after it
  was measured. The experiments in `src/harness/` and their output in `results/` are the record;
  say which versions were run.
- When the tool cannot tell, it says so ("not judged", "version not found") instead of guessing.
  A change that turns an "unknown" into an answer needs evidence that the answer is right.
- Keep "What it does not see" in the README and the limits in `docs/checker.md` true. If a change adds
  a blind spot, write it down there.

`npm audit` reports packages that only the experiments use; `npm audit --omit=dev`, which covers what users install,
reports none. Two are kept on purpose, because another version would not be the one that was measured: `@koa/router` 14
under oidc-provider 9.5.0, and `elliptic` under get-jwks, for which no fixed version exists. Do not run `npm audit fix`: it replaces
oidc-provider 9.5.0.

### Where it has been run

The 320 source tests pass on Windows 11 and on Linux (Ubuntu 26.04 under WSL2, x64) with Node 24.20. The
13 smoke tests of the built package and the 8 install tests pass on Node 20.20, 22.24, 24.20 and 26.15 on
both. To run the built package's tests on another runtime: `npx -y node@20 --test test/dist.smoke.mjs`.
The `matrix`, `signers` and `jose-versions` experiments write identical result files on Windows and Linux;
they have not been run on macOS, and nothing has been tried on Linux or Windows on ARM.

CI (`.github/workflows/ci.yml`) runs the source tests on Node 24 and 26 and the built package on Node 20, 22,
24 and 26, each on Linux (Ubuntu 26.04, x64), Windows (Server 2025, x64) and macOS (26, arm64).

## Scope

JWT signing and verification in Node.js projects, and the order in which an issuer and its
verifiers can move to ML-DSA (RFC 9964). Implementing cryptography is out of scope.
