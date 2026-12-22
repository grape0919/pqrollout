// Runs the detector on the public repositories whose sites were labelled
// (fixtures/gold/public-repos.json) and reports every difference: a site the
// detector no longer finds, one it finds that is not labelled, a field that
// differs, a changed count or verdict.
//
//   node src/harness/gold-check.ts <directory of clones> [--write]
//
// The clones are expected at <directory>/<owner>_<name>, checked out at the
// commit the labels were made on; a clone at another commit is skipped, since
// line numbers would not match. --write also refreshes results/detect/*.json.
// Exit code 1 when anything differs or a repository could not be checked.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

interface GoldSite {
  file: string;
  line: number;
  api: string;
  role: string;
  key: string;
  algorithms: string[] | string;
}
interface GoldRepo {
  repository: string;
  commit: string;
  verdict: string;
  byClass: Record<string, number>;
  sites: GoldSite[];
}
interface DetectedSite {
  file: string;
  line: number;
  api: string;
  role: string;
  key: string;
  algorithms: { kind: string; values?: string[] };
}

const args = process.argv.slice(2);
const write = args.includes('--write');
const clones = args.find((a) => !a.startsWith('--'));
if (!clones || !existsSync(clones)) {
  console.error('Usage: node src/harness/gold-check.ts <directory of clones> [--write]');
  process.exit(2);
}

const gold = JSON.parse(readFileSync('fixtures/gold/public-repos.json', 'utf8')) as { repositories: GoldRepo[] };
const algs = (a: string[] | string) => (Array.isArray(a) ? a.join('+') : a);
const describe = (s: GoldSite) => `${s.api} role=${s.role} key=${s.key} algorithms=${algs(s.algorithms)}`;

const out: string[] = [`# Detector against the labels (Node ${process.versions.node})`, ''];
out.push('| repository | labelled sites | found | same | differ | missing | extra | counts | verdict |');
out.push('|---|---|---|---|---|---|---|---|---|');
const details: string[] = [];
let failed = false;
let totalLabelled = 0;
let totalSame = 0;

for (const repo of gold.repositories) {
  const name = repo.repository.replace('/', '_');
  const dir = resolve(clones, name);
  if (!existsSync(dir)) {
    out.push(`| ${repo.repository} | ${repo.sites.length} | not checked: no clone at ${name} | | | | | | |`);
    failed = true;
    continue;
  }
  const head = spawnSync('git', ['-C', dir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
  if (head !== repo.commit) {
    out.push(`| ${repo.repository} | ${repo.sites.length} | not checked: clone is at ${head.slice(0, 10) || 'an unknown commit'}, labels are for ${repo.commit.slice(0, 10)} | | | | | | |`);
    failed = true;
    continue;
  }
  const run = spawnSync(process.execPath, ['src/detect/cli.ts', dir, '--json'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  const report = JSON.parse(run.stdout) as { summary: { root: string; verdict: string; byClass: Record<string, number> }; sites: DetectedSite[] };
  const found: GoldSite[] = report.sites.map((s) => ({
    file: s.file,
    line: s.line,
    api: s.api,
    role: s.role,
    key: s.key,
    algorithms: s.algorithms.kind === 'literal' ? s.algorithms.values! : s.algorithms.kind,
  }));

  // Match by position and API; what remains on either side is missing or extra.
  const id = (s: GoldSite) => `${s.file}:${s.line} ${s.api} ${s.role}`;
  const foundById = new Map(found.map((s) => [id(s), s]));
  const goldIds = new Set(repo.sites.map(id));
  let same = 0;
  const differ: string[] = [];
  const missing: string[] = [];
  for (const g of repo.sites) {
    const f = foundById.get(id(g));
    if (!f) missing.push(`  missing  ${g.file}:${g.line}  ${describe(g)}`);
    else if (f.key !== g.key || algs(f.algorithms) !== algs(g.algorithms)) differ.push(`  differs  ${g.file}:${g.line}  labelled ${describe(g)}; found ${describe(f)}`);
    else same++;
  }
  const extra = found.filter((s) => !goldIds.has(id(s))).map((s) => `  extra    ${s.file}:${s.line}  ${describe(s)}`);

  const classKeys = [...new Set([...Object.keys(repo.byClass), ...Object.keys(report.summary.byClass)])];
  const countDiffs = classKeys.filter((k) => (repo.byClass[k] ?? 0) !== (report.summary.byClass[k] ?? 0)).map((k) => `${k} ${repo.byClass[k] ?? 0}->${report.summary.byClass[k] ?? 0}`);
  const verdictSame = report.summary.verdict.startsWith(repo.verdict);

  totalLabelled += repo.sites.length;
  totalSame += same;
  const clean = !differ.length && !missing.length && !extra.length && !countDiffs.length && verdictSame;
  if (!clean) failed = true;
  out.push(
    `| ${repo.repository} | ${repo.sites.length} | ${found.length} | ${same} | ${differ.length} | ${missing.length} | ${extra.length} | ${countDiffs.length ? countDiffs.join(', ') : 'same'} | ${verdictSame ? 'same' : '**changed**'} |`,
  );
  if (!clean) {
    details.push('', `## ${repo.repository}`, '', '```', ...missing, ...differ, ...extra);
    if (!verdictSame) details.push(`  verdict  labelled "${repo.verdict}"; found "${report.summary.verdict}"`);
    details.push('```');
  }
  if (write) {
    mkdirSync('results/detect', { recursive: true });
    // The directory that was scanned, without the machine it was scanned on.
    const text = run.stdout.replaceAll(JSON.stringify(report.summary.root).slice(1, -1), name);
    writeFileSync(join('results/detect', `${name}.json`), text.endsWith('\n') ? text : `${text}\n`);
  }
}

out.push('', `${totalSame} of ${totalLabelled} labelled sites are reported exactly as labelled.`);
out.push('', 'The labels were made by one reviewer, Claude, the AI model that also wrote the detector; no person has checked them. The detector was corrected against these repositories, so this is a regression check, not a measure of accuracy.');
const text = [...out, ...details].join('\n') + '\n';
mkdirSync('results', { recursive: true });
writeFileSync('results/gold-check.md', text);
console.log(text);
if (failed) process.exitCode = 1;
