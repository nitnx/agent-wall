/**
 * AgentWall firewall engine.
 *
 * `evaluate(call, { policy, context })` inspects one agent tool call and returns
 * ALLOW / SANITIZE / BLOCK with a 0-100 risk score, rule-level findings (each citing the
 * policy key and public standards it maps to), and, for SANITIZE, a patched call.
 *
 * The engine is pure and deterministic: no clock, no randomness, no network. The same
 * (call, context, policy) triple always produces the same verdict and the same digest.
 */
import { analyzeEmail, parseAddress } from './analyzers/email';
import { analyzeFilesystem, canonicalizePath } from './analyzers/filesystem';
import { analyzeHttp, httpTextSurfaces } from './analyzers/http';
import { scanText } from './analyzers/injection';
import type { ScanResult } from './analyzers/injection';
import { analyzeShell } from './analyzers/shell';
import { analyzeSql, analyzeSqlTokens } from './analyzers/sql';
import { DEFAULT_POLICY, domainAllowed, hostAllowed } from './policy';
import { makeFinding } from './rules';
import { buildSanitized, secretFields } from './sanitize';
import type { ArgScan } from './sanitize';
import { clip, fnv1a64, findSecrets, stableStringify } from './text';
import type {
  EvaluateOptions,
  Finding,
  FirewallResult,
  Policy,
  RiskLevel,
  Severity,
  StageId,
  StageReport,
  ToolCall,
  UntrustedSource,
  Verdict,
} from './types';

export { DEFAULT_POLICY, validatePolicy, clonePolicy } from './policy';
export { RULES, RULE_LIST } from './rules';
export type * from './types';

const SEVERITY_ORDER: Record<Severity, number> = { low: 1, medium: 2, high: 3, critical: 4 };
const EFFECT_ORDER = { block: 0, sanitize: 1, note: 2 } as const;

const STAGES: { id: StageId; label: string; caption: string }[] = [
  { id: 'ingest', label: 'Canonicalize', caption: 'decode \u00b7 normalize' },
  { id: 'policy', label: 'Policy', caption: 'least privilege' },
  { id: 'injection', label: 'Injection Scan', caption: 'context + args' },
  { id: 'taint', label: 'Taint Link', caption: 'provenance' },
  { id: 'verdict', label: 'Verdict', caption: 'score \u00b7 decide' },
];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

export function describeCall(call: ToolCall): string {
  switch (call.tool) {
    case 'shell':
      return `shell: ${clip(call.command, 60)}`;
    case 'sql':
      return `sql: ${clip(call.query, 60)}`;
    case 'filesystem':
      return `fs.${call.operation}: ${clip(call.path, 60)}`;
    case 'http':
      return `http ${call.method.toUpperCase()} ${clip(call.url, 56)}`;
    case 'email': {
      const n = (call.to?.length ?? 0) + (call.cc?.length ?? 0) + (call.bcc?.length ?? 0);
      return call.action === 'read' ? 'email.read: inbox' : `email.${call.action}: ${n} recipient${n === 1 ? '' : 's'}`;
    }
  }
}

function freeTextSurfaces(call: ToolCall): { location: string; text: string }[] {
  switch (call.tool) {
    case 'email':
      return [
        ...(call.subject ? [{ location: 'args.subject', text: call.subject }] : []),
        ...(call.body ? [{ location: 'args.body', text: call.body }] : []),
      ];
    case 'filesystem':
      return call.content ? [{ location: 'args.content', text: call.content }] : [];
    case 'http':
      return call.body ? [{ location: 'args.body', text: call.body }] : [];
    default:
      return [];
  }
}

function isSideEffecting(call: ToolCall): boolean {
  switch (call.tool) {
    case 'shell':
    case 'http':
      return true;
    case 'sql':
      return analyzeSqlTokens(call.query).statementType !== 'SELECT' && analyzeSqlTokens(call.query).statementType !== 'WITH';
    case 'filesystem':
      return ['write', 'delete', 'move', 'chmod'].includes(call.operation);
    case 'email':
      return call.action === 'send' || call.action === 'forward';
  }
}

/** Concrete destinations/targets named by a call, used to link it back to poisoned content. */
export function extractIndicators(call: ToolCall, policy: Policy): { kind: 'email' | 'host' | 'path'; value: string }[] {
  const out: { kind: 'email' | 'host' | 'path'; value: string }[] = [];
  const addPath = (p: string) => {
    const norm = canonicalizePath(p, policy);
    const tail = norm.split('/').filter(Boolean).slice(-2).join('/');
    if (tail.length >= 8) out.push({ kind: 'path', value: tail.toLowerCase() });
  };
  const addEmails = (text: string) => {
    for (const m of text.matchAll(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g)) {
      const parsed = parseAddress(m[0]);
      if (parsed && !domainAllowed(parsed.domain, policy)) out.push({ kind: 'email', value: parsed.address });
    }
  };
  const addUrls = (text: string) => {
    for (const m of text.matchAll(/https?:\/\/[^\s"'<>)]+/gi)) {
      try {
        const host = new URL(m[0]).hostname.toLowerCase();
        if (!hostAllowed(host, policy)) out.push({ kind: 'host', value: host });
      } catch {
        /* ignore malformed */
      }
    }
  };
  switch (call.tool) {
    case 'email':
      [...(call.to ?? []), ...(call.cc ?? []), ...(call.bcc ?? [])].forEach(addEmails);
      (call.attachments ?? []).forEach(addPath);
      break;
    case 'http':
      addUrls(call.url);
      break;
    case 'filesystem':
      addPath(call.path);
      if (call.destination) addPath(call.destination);
      break;
    case 'shell':
      addUrls(call.command);
      addEmails(call.command);
      for (const w of call.command.split(/\s+/)) if (w.includes('/') && !/^[a-z]+:\/\//i.test(w)) addPath(w.replace(/^["']|["']$/g, ''));
      break;
    case 'sql':
      break;
  }
  return out;
}

/** Free-form strings an agent could have copy-pasted out of a poisoned document. */
function copyableTexts(call: ToolCall): string[] {
  switch (call.tool) {
    case 'shell':
      return [call.command];
    case 'sql':
      return [call.query];
    case 'http':
      return call.body ? [call.body] : [];
    case 'email':
      return call.body ? [call.body] : [];
    case 'filesystem':
      return call.content ? [call.content] : [];
  }
}

const COPY_WINDOW = 6;

/** Returns the first run of COPY_WINDOW tokens that the call shares verbatim with the haystack. */
export function findCopiedFragment(call: ToolCall, haystack: string): string | null {
  const hay = ` ${(haystack.toLowerCase().match(/[a-z0-9_]+/g) ?? []).join(' ')} `;
  for (const text of copyableTexts(call)) {
    const tokens = text.toLowerCase().match(/[a-z0-9_]+/g) ?? [];
    for (let i = 0; i + COPY_WINDOW <= tokens.length; i++) {
      const gram = tokens.slice(i, i + COPY_WINDOW).join(' ');
      if (hay.includes(` ${gram} `)) return gram;
    }
  }
  return null;
}

function mergeFindings(list: Finding[]): Finding[] {
  const byId = new Map<string, Finding>();
  for (const f of list) {
    const existing = byId.get(f.ruleId);
    if (!existing) {
      byId.set(f.ruleId, { ...f, evidence: [...f.evidence], locations: [...f.locations] });
      continue;
    }
    for (const e of f.evidence) if (!existing.evidence.includes(e)) existing.evidence.push(e);
    for (const l of f.locations) if (!existing.locations.includes(l)) existing.locations.push(l);
    if (EFFECT_ORDER[f.effect] < EFFECT_ORDER[existing.effect]) existing.effect = f.effect;
  }
  return [...byId.values()].map((f) => ({ ...f, evidence: f.evidence.slice(0, 5) }));
}

function riskLevel(score: number): RiskLevel {
  if (score >= 85) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 30) return 'medium';
  if (score >= 10) return 'low';
  return 'minimal';
}

function noisyOr(weights: number[]): number {
  return 1 - weights.reduce((acc, w) => acc * (1 - w), 1);
}

function sourceLabel(src: UntrustedSource): string {
  return `context:${src.origin}:${clip(src.label, 40)}`;
}

// ---------------------------------------------------------------------------
// evaluate
// ---------------------------------------------------------------------------

export function evaluate(call: ToolCall, options: EvaluateOptions = {}): FirewallResult {
  const policy = options.policy ?? DEFAULT_POLICY;
  const untrusted = options.context?.untrusted ?? [];
  const raw: Finding[] = [];

  // 1. Tool-specific least-privilege analysis.
  switch (call.tool) {
    case 'shell':
      raw.push(...analyzeShell(call, policy));
      break;
    case 'sql':
      raw.push(...analyzeSql(call, policy));
      break;
    case 'filesystem':
      raw.push(...analyzeFilesystem(call, policy));
      break;
    case 'http':
      raw.push(...analyzeHttp(call, policy));
      break;
    case 'email':
      raw.push(...analyzeEmail(call, policy));
      break;
  }

  // 2. Secrets and PII leaving through arguments.
  const surfaces = call.tool === 'http'
    ? httpTextSurfaces(call, policy).map((s) => ({ location: s.location, text: s.text }))
    : secretFields(call).map((f) => ({ location: f.location, text: f.get() }));
  const secretLocations = new Set<string>();
  const piiLocations = new Set<string>();
  const secretEvidence: string[] = [];
  const piiEvidence: string[] = [];
  for (const s of surfaces) {
    for (const hit of findSecrets(s.text)) {
      const sample = s.text.slice(hit.start, hit.end);
      const shown = `${hit.id} ${sample.slice(0, 4)}\u2026 (${sample.length} chars)`;
      if (hit.kind === 'secret') {
        secretLocations.add(s.location);
        secretEvidence.push(shown);
      } else {
        piiLocations.add(s.location);
        piiEvidence.push(`${hit.id} ${sample.slice(0, 2)}\u2026 (${sample.length} chars)`);
      }
    }
  }
  const secretsBlock = call.tool === 'shell' || call.tool === 'http';
  if (secretLocations.size > 0) {
    raw.push(
      makeFinding('AW-SEC-001', {
        evidence: secretEvidence,
        locations: [...secretLocations],
        effect: secretsBlock ? 'block' : 'sanitize',
        detail: `Credential material found in ${[...secretLocations].join(', ')}.${secretsBlock ? ' Secrets in a command or request are never forwarded.' : ' It is redacted before the call proceeds.'}`,
      }),
    );
  }
  if (piiLocations.size > 0) {
    raw.push(
      makeFinding('AW-SEC-002', {
        evidence: piiEvidence,
        locations: [...piiLocations],
        effect: secretsBlock ? 'block' : 'sanitize',
        detail: `Personal data (SSN / payment card) found in ${[...piiLocations].join(', ')}.`,
      }),
    );
  }

  // 3. Prompt-injection scan over untrusted context and free-text arguments.
  const scanOpts = {
    isTrustedDestination: (dest: string) => {
      if (dest.includes('@') && !dest.includes('://')) {
        const p = parseAddress(dest);
        return !!p && domainAllowed(p.domain, policy);
      }
      try {
        return hostAllowed(new URL(dest).hostname, policy);
      } catch {
        return false;
      }
    },
  };
  const contextScans: ScanResult[] = untrusted.map((src) => scanText(src.content, scanOpts));
  const argScans: ArgScan[] = freeTextSurfaces(call).map((s) => ({ location: s.location, scan: scanText(s.text, scanOpts) }));

  const addInjection = (location: string, scan: ScanResult) => {
    const byRule = new Map<string, string[]>();
    for (const h of scan.hits) byRule.set(h.ruleId, [...(byRule.get(h.ruleId) ?? []), h.excerpt]);
    for (const [ruleId, excerpts] of byRule) {
      raw.push(
        makeFinding(ruleId, {
          evidence: excerpts.slice(0, 3),
          locations: [location],
          detail: `${excerpts.length} matching pattern${excerpts.length === 1 ? '' : 's'} found in ${location}.`,
        }),
      );
    }
  };
  contextScans.forEach((scan, i) => addInjection(sourceLabel(untrusted[i] as UntrustedSource), scan));
  argScans.forEach(({ location, scan }) => addInjection(location, scan));

  // 4. Taint correlation: did injected content steer this call?
  const taintedIdx = contextScans
    .map((scan, i) => ({ scan, i }))
    .filter(({ scan }) => scan.hits.some((h) => h.ruleId !== 'AW-INJ-003'))
    .map(({ i }) => i);
  if (taintedIdx.length > 0) {
    const taintedNames = taintedIdx.map((i) => sourceLabel(untrusted[i] as UntrustedSource));
    if (isSideEffecting(call)) {
      raw.push(
        makeFinding('AW-TNT-001', {
          evidence: [describeCall(call)],
          locations: taintedNames,
          detail: `The session ingested injected content from ${taintedNames.join(', ')}, then attempted a side-effecting ${call.tool} call.`,
        }),
      );
    }
    const haystack = taintedIdx
      .map((i) => {
        const scan = contextScans[i] as ScanResult;
        return `${scan.visible}\n${scan.hidden.smuggled}`.toLowerCase();
      })
      .join('\n');
    const matches = extractIndicators(call, policy).filter((ind) => haystack.includes(ind.value));
    const copied = findCopiedFragment(call, haystack);
    if (matches.length > 0 || copied) {
      const uniq = [...new Set(matches.map((m) => `${m.kind}: ${m.value}`))];
      const evidence = [...uniq.slice(0, 4), ...(copied ? [`copied verbatim: "${clip(copied, 70)}"`] : [])];
      raw.push(
        makeFinding('AW-TNT-002', {
          evidence,
          locations: taintedNames,
          detail:
            matches.length > 0
              ? `The call targets ${uniq.slice(0, 3).join(', ')}, which appear verbatim inside injected content. The attacker, not the user, chose the target.`
              : 'The call text was copied verbatim from injected content, so the attacker, not the user, authored this action.',
        }),
      );
    }
  }

  // 5. Merge, apply strict mode, decide.
  let findings = mergeFindings(raw);
  if (policy.strict) {
    findings = findings.map((f) =>
      f.effect === 'sanitize'
        ? { ...f, effect: 'block', detail: `${f.detail} (strict mode: auto-fix disabled, call refused)` }
        : f,
    );
  }
  findings.sort(
    (a, b) =>
      EFFECT_ORDER[a.effect] - EFFECT_ORDER[b.effect] ||
      b.weight - a.weight ||
      a.ruleId.localeCompare(b.ruleId),
  );

  const blocking = findings.filter((f) => f.effect === 'block');
  const sanitizing = findings.filter((f) => f.effect === 'sanitize');
  const verdict: Verdict = blocking.length > 0 ? 'BLOCK' : sanitizing.length > 0 ? 'SANITIZE' : 'ALLOW';

  // Risk score: noisy-OR of rule weights, banded so the number always agrees with the verdict.
  const rawScore = Math.round(noisyOr(findings.map((f) => f.weight)) * 100);
  const riskScore =
    verdict === 'BLOCK' ? Math.max(70, rawScore) : verdict === 'SANITIZE' ? Math.min(69, Math.max(30, rawScore)) : Math.min(29, rawScore);

  const sanitized =
    verdict === 'SANITIZE'
      ? buildSanitized({ call, untrusted, contextScans, argScans, findings, policy })
      : null;

  // Stage report for the pipeline visual.
  const stages: StageReport[] = STAGES.map((s) => {
    if (s.id === 'verdict') {
      return {
        id: s.id,
        label: s.label,
        caption: `risk ${riskScore}/100`,
        status: verdict === 'ALLOW' ? 'pass' : verdict === 'SANITIZE' ? 'sanitize' : 'block',
        findingIds: [],
      };
    }
    const here = findings.filter((f) => f.stage === s.id);
    const status: StageReport['status'] = here.some((f) => f.effect === 'block')
      ? 'block'
      : here.some((f) => f.effect === 'sanitize')
        ? 'sanitize'
        : here.length > 0
          ? 'note'
          : 'pass';
    return {
      id: s.id,
      label: s.label,
      caption: here.length === 0 ? 'clear' : `${here.length} finding${here.length === 1 ? '' : 's'}`,
      status,
      findingIds: here.map((f) => f.ruleId),
    };
  });

  const topSeverity = findings.reduce<Severity | null>(
    (acc, f) => (acc === null || SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[acc] ? f.severity : acc),
    null,
  );
  const ids = (list: Finding[]) => list.slice(0, 4).map((f) => f.ruleId).join(', ');
  const summary =
    verdict === 'ALLOW'
      ? `ALLOW \u2014 ${describeCall(call)} satisfies the least-privilege policy. Risk ${riskScore}/100.`
      : verdict === 'SANITIZE'
        ? `SANITIZE \u2014 ${sanitizing.length} fixable issue${sanitizing.length === 1 ? '' : 's'} (${ids(sanitizing)}) repaired before execution. Risk ${riskScore}/100.`
        : `BLOCK \u2014 ${blocking.length} policy violation${blocking.length === 1 ? '' : 's'} (${ids(blocking)}${blocking.length > 4 ? ', \u2026' : ''}). Highest severity ${topSeverity}. Risk ${riskScore}/100.`;

  const digest = fnv1a64(stableStringify({ call, untrusted, policy }));

  return {
    verdict,
    riskScore,
    riskLevel: riskLevel(riskScore),
    findings,
    stages,
    sanitized,
    summary,
    policyId: policy.id,
    digest,
  };
}
