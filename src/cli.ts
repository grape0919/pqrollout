#!/usr/bin/env node
// pqrollout <command> [...]
//   check <dir>     read a project; with --stage, gate it (exit 1 when not met)
//   fleet ...       judge an issuer and the services that verify its tokens
//   probe <url>     read what a running issuer publishes
import { readFileSync } from 'node:fs';

const COMMANDS: Record<string, string> = {
  check: './detect/cli',
  detect: './detect/cli',
  fleet: './fleet/cli',
  probe: './probe/cli',
};
const HELP = `pqrollout: check how ready JWT handling is for a move to ML-DSA (RFC 9964)

  pqrollout check <dir> [--stage accept-new|emit-new|reject-old] [--strict | --allow-unjudged] [--json]
                         [--target ML-DSA-65] [--baseline <file>] [--write-baseline <file>]
                         [--config pq-migration.json] [--include-tests] [--package <dir> ...]
  pqrollout fleet --issuer <dir> | --issuer-url <url>  --verifier <dir> [--verifier <dir> ...]
                         [--stage <stage>] [--strict | --allow-unjudged] [--json] [--config pq-fleet.json]
  pqrollout probe <issuer URL> [--expect classical|published|advertised|target-only] [--json]
  pqrollout probe <JWKS URL> --jwks
  pqrollout --version

Exit codes: 0 ok, 1 conditions not met, 2 usage or read error.`;

const command = process.argv[2];
if (!command || command === '--help' || command === '-h' || command === 'help') {
  console.log(HELP);
  process.exit(command ? 0 : 2);
}
if (command === '--version' || command === '-v') {
  // package.json is one level up from both src/ and dist/.
  console.log(JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version);
  process.exit(0);
}
const target = COMMANDS[command];
if (!target) {
  console.error(`Unknown command "${command}".\n\n${HELP}`);
  process.exit(2);
}
// Each command reads process.argv itself; drop the command name and hand over.
process.argv.splice(2, 1);
// Same extension as this file: .ts when run from source, .js when built.
const ext = import.meta.url.endsWith('.ts') ? '.ts' : '.js';
try {
  await import(`${target}${ext}`);
} catch (e) {
  // Exit 1 means "conditions not met". A failure of the tool itself must not look like that.
  console.error(`pqrollout ${command} failed: ${e instanceof Error ? e.stack : e}`);
  process.exit(2);
}
