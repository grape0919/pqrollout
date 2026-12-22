# Contributing

pqrollout is experimental and small. Reports of wrong results are the most useful contribution.

## Reporting a wrong result

If `pqrollout check` misreads a project (a sign or verify call it missed, an algorithm list it read
wrongly, a library version it got wrong, a verdict that does not match the code), open an issue with:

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
- Keep the README's limits section true. If a change adds a blind spot, write it down there.

## Scope

JWT signing and verification in Node.js projects, and the order in which an issuer and its
verifiers can move to ML-DSA (RFC 9964). Implementing cryptography is out of scope.
