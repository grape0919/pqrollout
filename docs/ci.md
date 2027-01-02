# Running the checks in CI

The tool needs Node.js 20 or later and nothing else. It does not need the project's dependencies
installed, and it runs no project code.

Name the version, as below: before 1.0 a new version can change verdicts, and a gate should not change
its answer on its own. The shorter `npx pqrollout` in the later examples stands for the same command.

## A single service

Put the stage in `pq-migration.json` at the repository root:

```json
{ "stage": "accept-new", "target": "ML-DSA-65", "baseline": "pq-baseline.json" }
```

```yaml
# .github/workflows/pq-migration.yml
name: pq-migration
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npx --yes pqrollout@0.4.0 check .
```

The job fails when the code does not meet the declared stage, or when it moves backwards relative
to `pq-baseline.json`. Record a new baseline after a deliberate step forward:

```
npx pqrollout check . --write-baseline pq-baseline.json
```

A site of the project's own whose algorithms cannot be read from the code fails the job, and so does a
`jwt.verify` or `jwtVerify` handed on to where it cannot be followed. Where the
algorithms come from configuration or a caller and you know the value, declare it under `sites` in
`pq-migration.json` with the reason (see `checker.md`, "Project file"). The gate then judges those
sites on the declared algorithms and lists them separately, and a declaration that no longer
matches a site shows up as a warning. While you work through them, `"allowUnjudged": true` (or
`--allow-unjudged`) lets them through; the output says it did.

`--strict` (or `"strict": true`) goes further and fails the job on anything not judged, including
libraries whose calls the tool does not read.

In a repository with several packages, gate them one at a time so that a service that is behind
does not fail the job of one that is ready. Run from the repository root and name the package:

```
npx pqrollout check . --stage accept-new --package packages/api
npx pqrollout check . --stage emit-new   --package packages/auth
```

`--stage` on the command line overrides the stage in `pq-migration.json`, so each package can sit at
its own stage. Without `--package` the whole repository is judged, and the output lists the result
per package.

## An issuer and its verifiers

In a repository that can see every service (a monorepo, or a job that checks the others out):

```json
{
  "target": "ML-DSA-65",
  "issuer": "services/auth",
  "issuerUrl": "https://auth.example.com",
  "verifiers": ["services/orders", "services/billing"]
}
```

```yaml
      - run: npx --yes pqrollout@0.4.0 fleet --config pq-fleet.json --stage accept-new
```

Run this on the issuer's pull requests in particular: it fails a change that makes the issuer sign
with the new algorithm while a listed verifier cannot accept it, or while the running issuer has
not published the key.

## A running issuer

```yaml
      - run: npx --yes pqrollout@0.4.0 probe https://auth.example.com --expect advertised
```

Sends two unauthenticated GET requests. Useful as a scheduled job, to notice when an identity
provider you depend on starts publishing an ML-DSA key.

## Exit codes

| code | meaning |
|---|---|
| 0 | conditions met, or not applicable (HMAC only) |
| 1 | conditions not met, broken state, mismatch, code of your own that could not be read, or nothing to read at that path |
| 2 | usage error, a directory or file that cannot be read, an unreachable issuer, or a failure of the tool |
