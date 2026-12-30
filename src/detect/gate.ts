// Stage gate: given what the detector read, decide whether a project satisfies
// the conditions of a migration stage.
//
//   accept-new   every public-key verifier can and does accept the new algorithm,
//                while nothing signs with it yet
//   emit-new     as above, and every public-key signer uses the new algorithm
//   reject-old   as above, and no verifier still accepts a classical algorithm
//
// Three invariants are enforced:
//   I1 compatibility  no producer emits what some consumer cannot accept
//   I2 policy floor   after reject-old, nothing accepts less than the target
//   I3 monotonicity   compared with a recorded baseline, nothing moves backwards
import type { Site } from './analyze.ts';
import { classifyAlg } from './capabilities.ts';

export const STAGES = ['accept-new', 'emit-new', 'reject-old'] as const;
export type Stage = (typeof STAGES)[number];

export type SiteClass = 'hmac' | 'asymmetric' | 'pq-ready' | 'no-allowlist' | 'unresolved' | 'inherited' | 'n/a';

export interface GateInput {
  stage: Stage;
  target: string;
  sites: { site: Site; cls: SiteClass; external?: { name: string; basis: string } }[];
  /** Findings from the detector that say a library or runtime cannot handle ML-DSA. */
  blockers: { rule: string; where: string; message: string }[];
  baseline?: Baseline;
  /** Library functions referred to but not read as a call: what goes through them is not judged. */
  unread?: { where: string; reason: string; fails?: boolean }[];
}

export interface Baseline {
  schemaVersion?: 1;
  stage: Stage;
  target: string;
  sites: { file: string; api: string; role: string; algorithms: string[] | string }[];
}

export interface Violation {
  invariant: 'I1' | 'I2' | 'I3';
  rule: string;
  where: string;
  message: string;
}

export interface GateResult {
  stage: Stage;
  target: string;
  applicable: boolean;
  /** Verifiers of public-key tokens of the project's own that were read. */
  publicKeyVerifiers: number;
  violations: Violation[];
  /**
   * What the gate could not judge. Entries with `fails` hold the gate back by default: a site of
   * the project's own whose algorithms could not be read, which may be a public-key verifier that
   * rejects the target. The others fail it only with --strict.
   */
  unverified: { where: string; reason: string; fails?: boolean }[];
  /** Sites that handle another party's tokens: reported, not held to this stage. */
  /** `issuer` is the other party: the issuer for a verifier, the receiver for a signer. */
  external: { where: string; role: Site['role']; issuer: string; basis: string; algorithms: string[] | string }[];
  /** Sites judged on algorithms the project file declares, not on the code. */
  declared: { where: string; api: string; algorithms: string[]; reason: string }[];
  passed: boolean;
}

const at = (s: Site) => `${s.file}:${s.line}`;
const algsOf = (s: Site): string[] | string => (s.algorithms.kind === 'literal' ? s.algorithms.values : s.algorithms.kind);
const isClassicalPublicKey = (alg: string) => classifyAlg(alg) === 'classical';

export function toBaseline(stage: Stage, target: string, sites: Site[]): Baseline {
  return {
    schemaVersion: 1,
    stage,
    target,
    sites: sites.map((s) => ({ file: s.file, api: s.api, role: s.role, algorithms: algsOf(s) })),
  };
}

export const UNKNOWN_KEY = 'no algorithm list, and the code does not show whether the key is a shared secret or a public key';
/** What to look at when the algorithms are not written at the call. */
export function notReadable(s: Site): string {
  const source = s.algorithms.kind === 'unresolved' ? s.algorithms.source : undefined;
  const signer = s.role === 'sign' || s.role === 'issue';
  if (source === 'key') return 'the algorithm is the one of the key it is given, so it changes with the key, not with this code';
  if (source === 'configuration') return 'algorithms are set from configuration; check the deployed value';
  if (source === 'caller') return `algorithms are passed in by the caller; check where this ${signer ? 'signer' : 'verifier'} is called from`;
  if (source === 'field') return 'algorithms are held in a field that is set elsewhere; check where the object is built';
  if (s.algorithms.kind === 'unresolved' && s.algorithms.why === UNKNOWN_KEY) return UNKNOWN_KEY;
  return 'algorithms are not readable from the code';
}
/** The same, as a sentence that follows the reason in a finding. */
export const notReadableAdvice = (s: Site) => {
  const text = notReadable(s);
  return text === 'algorithms are not readable from the code' ? 'The algorithms could not be read from the code.' : `${text[0]!.toUpperCase()}${text.slice(1)}.`;
};

/**
 * strict: everything not judged fails the gate.
 * allowUnjudged: nothing not judged fails it, not even the project's own unreadable sites (the
 * behaviour before 2026-12-21, for a project that adopts the gate before it has declared them).
 */
export function evaluate(input: GateInput, strict = false, allowUnjudged = false): GateResult {
  const { stage, target, sites, blockers, baseline } = input;
  const rank = STAGES.indexOf(stage);
  const violations: Violation[] = [];
  const unverified: GateResult['unverified'] = [...(input.unread ?? [])];
  const external: GateResult['external'] = [];
  const declared: GateResult['declared'] = [];

  const publicKey = sites.filter((x) => !x.external).filter((x) => x.cls === 'asymmetric' || x.cls === 'pq-ready' || x.cls === 'no-allowlist');
  const applicable = publicKey.length > 0;
  const publicKeyVerifiers = publicKey.filter((x) => x.site.role === 'verify' || x.site.role === 'config').length;

  if (applicable || sites.some((x) => x.external)) {
    // I1: a consumer that cannot handle the algorithm at all.
    for (const b of blockers) {
      violations.push({ invariant: 'I1', rule: b.rule, where: b.where, message: b.message });
    }
  }

  for (const { site: s, cls, external: ext } of sites) {
    if (s.algorithms.kind === 'literal' && s.algorithms.declared !== undefined) {
      declared.push({ where: at(s), api: s.api, algorithms: s.algorithms.values, reason: s.algorithms.declared });
    }
    if (cls === 'hmac' || cls === 'n/a') continue;
    if (ext) {
      // The other party decides when this changes. The library and runtime
      // checks above still apply: the code must be able to follow when it does.
      external.push({ where: at(s), role: s.role, issuer: ext.name, basis: ext.basis, algorithms: algsOf(s) });
      continue;
    }
    const literal = s.algorithms.kind === 'literal' ? s.algorithms.values : undefined;

    if (cls === 'unresolved' || cls === 'inherited') {
      // An unreadable site of the project's own could be a verifier that rejects the target, so
      // the gate does not pass over it (wiki and medplum passed that way; results/heldout-6.md).
      // A site that inherits module configuration is judged at the module registration.
      unverified.push({
        where: at(s),
        reason: cls === 'inherited' ? `${s.api} takes its algorithms from module configuration` : `${s.api}: ${notReadable(s)}`,
        ...(cls === 'unresolved' && !allowUnjudged ? { fails: true } : {}),
      });
      continue;
    }

    if (s.role === 'verify' || s.role === 'config') {
      if (literal && !literal.includes(target)) {
        violations.push({
          invariant: 'I1',
          rule: 'verifier-does-not-accept-target',
          where: at(s),
          message: `${s.api} accepts ${literal.join(', ')} but not ${target}. Every verifier has to accept ${target} before any issuer signs with it.`,
        });
      }
      if (!literal && cls === 'no-allowlist') {
        if (rank >= STAGES.indexOf('reject-old')) {
          violations.push({
            invariant: 'I2',
            rule: 'verifier-without-allowlist',
            where: at(s),
            message: `${s.api} has no algorithm list, so it cannot be shown to reject classical algorithms.`,
          });
        } else {
          unverified.push({ where: at(s), reason: `${s.api} has no algorithm list; what it accepts depends on the key it is given` });
        }
      }
      if (literal && rank >= STAGES.indexOf('reject-old')) {
        const old = literal.filter(isClassicalPublicKey);
        if (old.length) {
          violations.push({
            invariant: 'I2',
            rule: 'verifier-still-accepts-classical',
            where: at(s),
            message: `${s.api} still accepts ${old.join(', ')}. At reject-old only ${target} may remain.`,
          });
        }
      }
    }

    if (s.role === 'issue' && literal) {
      // An issuer's enabled set. Listing the target early is harmless: nothing
      // is signed with it until a client or the default asks for it.
      if (!literal.includes(target) && rank >= STAGES.indexOf('emit-new')) {
        violations.push({
          invariant: 'I1',
          rule: 'issuer-cannot-sign-target',
          where: at(s),
          message: `${s.api} allows ${literal.join(', ')} but not ${target}, so the issuer cannot sign with it. At ${stage} it has to be listed.`,
        });
      }
      if (rank >= STAGES.indexOf('reject-old')) {
        const old = literal.filter(isClassicalPublicKey);
        if (old.length) {
          violations.push({
            invariant: 'I2',
            rule: 'issuer-still-offers-classical',
            where: at(s),
            message: `${s.api} still allows ${old.join(', ')}. At reject-old only ${target} may remain.`,
          });
        }
      }
    }

    if (s.role === 'sign' && literal) {
      const emitsTarget = literal.includes(target);
      if (emitsTarget && rank < STAGES.indexOf('emit-new')) {
        violations.push({
          invariant: 'I1',
          rule: 'signs-before-stage',
          where: at(s),
          message: `${s.api} signs with ${target} while the declared stage is ${stage}. Signing starts at emit-new, after every verifier accepts it.`,
        });
      }
      if (!emitsTarget && rank >= STAGES.indexOf('emit-new')) {
        violations.push({
          invariant: 'I1',
          rule: 'signer-still-classical',
          where: at(s),
          message: `${s.api} signs with ${literal.join(', ')}. At ${stage} signers use ${target}.`,
        });
      }
    }
  }

  // I3: nothing moves backwards relative to the recorded baseline.
  if (baseline) {
    if (baseline.target !== target) {
      violations.push({ invariant: 'I3', rule: 'target-changed', where: '(baseline)', message: `Baseline target is ${baseline.target}, current target is ${target}.` });
    }
    if (STAGES.indexOf(baseline.stage) > rank) {
      violations.push({ invariant: 'I3', rule: 'stage-regressed', where: '(baseline)', message: `Baseline recorded stage ${baseline.stage}; the declared stage ${stage} is earlier.` });
    }
    // Match sites by file, API and role, in order of appearance.
    const key = (x: { file: string; api: string; role: string }) => `${x.file}|${x.api}|${x.role}`;
    const current = new Map<string, Site[]>();
    for (const { site } of sites) current.set(key(site), [...(current.get(key(site)) ?? []), site]);
    const seen = new Map<string, number>();
    for (const b of baseline.sites) {
      const k = key(b);
      const i = seen.get(k) ?? 0;
      seen.set(k, i + 1);
      if (!Array.isArray(b.algorithms)) continue; // baseline could not read this site either
      const now = current.get(k)?.[i];
      if (!now) continue; // site removed or moved to another file: not judged
      const nowAlgs = now.algorithms.kind === 'literal' ? now.algorithms.values : undefined;
      const before = b.algorithms as string[];
      if (before.includes(baseline.target) && !(nowAlgs?.includes(baseline.target) ?? false)) {
        violations.push({
          invariant: 'I3',
          rule: 'target-removed',
          where: at(now),
          message: `${now.api} had ${baseline.target} in the baseline and no longer has it (now: ${nowAlgs?.join(', ') ?? now.algorithms.kind}).`,
        });
      }
      if (b.role !== 'sign' && nowAlgs) {
        const readded = nowAlgs.filter((a) => isClassicalPublicKey(a) && !before.includes(a));
        if (readded.length) {
          violations.push({
            invariant: 'I3',
            rule: 'classical-reintroduced',
            where: at(now),
            message: `${now.api} now accepts ${readded.join(', ')}, which the baseline did not.`,
          });
        }
      }
    }
  }

  const passed = violations.length === 0 && !unverified.some((u) => u.fails) && (!strict || unverified.length === 0);
  return { stage, target, applicable, publicKeyVerifiers, violations, unverified, external, declared, passed };
}
