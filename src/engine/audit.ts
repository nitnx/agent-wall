import { describeCall } from './firewall';
import { clip, redactSecrets } from './text';
import type { FirewallResult, Policy, ToolCall, Verdict } from './types';

export const AUDIT_SCHEMA = 'agentwall.audit/v1';
export const AGENTWALL_VERSION = '1.0.0';

export interface AuditEntry {
  seq: number;
  /** ISO-8601 timestamp supplied by the caller (the engine itself never reads the clock). */
  at: string;
  scenario: string;
  call: ToolCall;
  untrustedLabels: string[];
  result: FirewallResult;
}

export interface AuditMeta {
  generatedAt: string;
  policy: Pick<Policy, 'id' | 'name' | 'strict'>;
}

export interface AuditReport {
  schema: typeof AUDIT_SCHEMA;
  generator: { name: 'AgentWall'; version: string };
  generatedAt: string;
  policy: AuditMeta['policy'];
  summary: { total: number; allow: number; sanitize: number; block: number; maxRisk: number };
  entries: {
    seq: number;
    at: string;
    scenario: string;
    description: string;
    verdict: Verdict;
    riskScore: number;
    riskLevel: string;
    digest: string;
    summary: string;
    call: unknown;
    untrustedSources: string[];
    findings: {
      ruleId: string;
      title: string;
      severity: string;
      effect: string;
      weight: number;
      policyPath: string | null;
      citations: string[];
      locations: string[];
      evidence: string[];
    }[];
    sanitization: { ruleId: string; target: string; before: string; after: string }[];
  }[];
}

/** Deep-copy a value, redacting any secret-shaped substring in every string leaf. */
export function redactDeep<T>(value: T): T {
  if (typeof value === 'string') return redactSecrets(value).text as unknown as T;
  if (Array.isArray(value)) return value.map((v) => redactDeep(v)) as unknown as T;
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, redactDeep(v)])) as T;
  }
  return value;
}

export function summarize(entries: AuditEntry[]): AuditReport['summary'] {
  const count = (v: Verdict) => entries.filter((e) => e.result.verdict === v).length;
  return {
    total: entries.length,
    allow: count('ALLOW'),
    sanitize: count('SANITIZE'),
    block: count('BLOCK'),
    maxRisk: entries.reduce((m, e) => Math.max(m, e.result.riskScore), 0),
  };
}

export function buildAuditReport(entries: AuditEntry[], meta: AuditMeta): AuditReport {
  return {
    schema: AUDIT_SCHEMA,
    generator: { name: 'AgentWall', version: AGENTWALL_VERSION },
    generatedAt: meta.generatedAt,
    policy: { id: meta.policy.id, name: meta.policy.name, strict: meta.policy.strict },
    summary: summarize(entries),
    entries: entries.map((e) => ({
      seq: e.seq,
      at: e.at,
      scenario: e.scenario,
      description: redactSecrets(describeCall(e.call)).text,
      verdict: e.result.verdict,
      riskScore: e.result.riskScore,
      riskLevel: e.result.riskLevel,
      digest: e.result.digest,
      summary: e.result.summary,
      call: redactDeep(e.call),
      untrustedSources: e.untrustedLabels,
      findings: e.result.findings.map((f) => ({
        ruleId: f.ruleId,
        title: f.title,
        severity: f.severity,
        effect: f.effect,
        weight: f.weight,
        policyPath: f.policyPath ?? null,
        citations: f.citations,
        locations: f.locations,
        evidence: f.evidence,
      })),
      sanitization: (e.result.sanitized?.changes ?? []).map((c) => ({ ...c })),
    })),
  };
}

export function toAuditJSON(entries: AuditEntry[], meta: AuditMeta): string {
  return `${JSON.stringify(buildAuditReport(entries, meta), null, 2)}\n`;
}

const cell = (s: string) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');

export function toAuditMarkdown(entries: AuditEntry[], meta: AuditMeta): string {
  const report = buildAuditReport(entries, meta);
  const { summary } = report;
  const lines: string[] = [];
  lines.push('# AgentWall Audit Report', '');
  lines.push(`- **Schema:** \`${report.schema}\``);
  lines.push(`- **Generated:** ${report.generatedAt}`);
  lines.push(`- **Policy:** ${report.policy.name} (\`${report.policy.id}\`${report.policy.strict ? ', strict' : ''})`);
  lines.push(`- **Engine:** AgentWall ${report.generator.version}, deterministic, offline`, '');
  lines.push('## Summary', '');
  lines.push('| Calls | ALLOW | SANITIZE | BLOCK | Max risk |');
  lines.push('| ---: | ---: | ---: | ---: | ---: |');
  lines.push(`| ${summary.total} | ${summary.allow} | ${summary.sanitize} | ${summary.block} | ${summary.maxRisk}/100 |`, '');

  if (report.entries.length === 0) {
    lines.push('_No tool calls were evaluated in this session._', '');
    return lines.join('\n');
  }

  lines.push('## Timeline', '');
  lines.push('| # | Verdict | Risk | Scenario | Call |');
  lines.push('| ---: | --- | ---: | --- | --- |');
  for (const e of report.entries) {
    lines.push(`| ${e.seq} | **${e.verdict}** | ${e.riskScore} | ${cell(e.scenario)} | \`${cell(clip(e.description, 70))}\` |`);
  }
  lines.push('');

  lines.push('## Decisions', '');
  for (const e of report.entries) {
    lines.push(`### #${e.seq} ${e.verdict}: ${e.description}`, '');
    lines.push(`- **Scenario:** ${e.scenario}`);
    lines.push(`- **Risk:** ${e.riskScore}/100 (${e.riskLevel})`);
    lines.push(`- **Digest:** \`${e.digest}\``);
    if (e.untrustedSources.length > 0) lines.push(`- **Untrusted context:** ${e.untrustedSources.join('; ')}`);
    lines.push(`- **Summary:** ${e.summary}`, '');
    if (e.findings.length > 0) {
      lines.push('| Rule | Severity | Effect | Policy key | Citations |');
      lines.push('| --- | --- | --- | --- | --- |');
      for (const f of e.findings) {
        lines.push(
          `| \`${f.ruleId}\` ${cell(f.title)} | ${f.severity} | ${f.effect} | ${f.policyPath ? `\`${f.policyPath}\`` : '-'} | ${cell(f.citations.join('; '))} |`,
        );
      }
      lines.push('');
      lines.push('Evidence:', '');
      for (const f of e.findings) {
        for (const ev of f.evidence.slice(0, 2)) lines.push(`- \`${f.ruleId}\`: \`${cell(clip(ev, 110)).replace(/`/g, "'")}\``);
      }
      lines.push('');
    } else {
      lines.push('No findings. The call satisfies the least-privilege policy.', '');
    }
    if (e.sanitization.length > 0) {
      lines.push('Sanitization applied:', '');
      lines.push('```diff');
      for (const c of e.sanitization) {
        lines.push(`# ${c.ruleId} @ ${c.target}`);
        lines.push(`- ${clip(c.before, 160)}`);
        lines.push(`+ ${clip(c.after, 160)}`);
      }
      lines.push('```', '');
    }
  }
  return lines.join('\n');
}
