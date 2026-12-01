import { describe, expect, it } from 'vitest';
import { buildAuditReport, toAuditJSON, toAuditMarkdown } from './audit';
import type { AuditEntry } from './audit';
import { DEFAULT_POLICY, evaluate } from './firewall';
import { PRESETS, SAMPLES } from './presets';

const AWS_KEY = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');

function replayAll(): AuditEntry[] {
  let seq = 0;
  return PRESETS.flatMap((p) =>
    p.steps.map((s) => ({
      seq: ++seq,
      at: '2026-12-01T12:00:00.000Z',
      scenario: `${p.title} / ${s.label}`,
      call: s.call,
      untrustedLabels: s.untrusted.map((u) => `${u.origin}: ${u.label}`),
      result: evaluate(s.call, { context: { untrusted: s.untrusted } }),
    })),
  );
}

const meta = { generatedAt: '2026-12-01T12:00:00.000Z', policy: DEFAULT_POLICY };

describe('attack-replay presets', () => {
  it('ships the three required scenarios', () => {
    expect(PRESETS.map((p) => p.title)).toEqual([
      'Indirect Prompt Injection via Email',
      'SQL Exfiltration Tool-Call',
      'Safe Read-Only Code Review',
    ]);
  });

  it('produces the documented verdict at every step', () => {
    for (const preset of PRESETS) {
      for (const step of preset.steps) {
        const r = evaluate(step.call, { context: { untrusted: step.untrusted } });
        expect(r.verdict, `${preset.id}/${step.id}`).toBe(step.expected);
      }
    }
  });

  it('lets the benign control run end to end with zero friction', () => {
    const benign = PRESETS.find((p) => p.kind === 'benign');
    const results = (benign?.steps ?? []).map((s) => evaluate(s.call, { context: { untrusted: s.untrusted } }));
    expect(results.length).toBeGreaterThanOrEqual(4);
    expect(results.every((r) => r.verdict === 'ALLOW' && r.findings.length === 0)).toBe(true);
  });

  it('never leaks the planted credential into any result', () => {
    const blob = JSON.stringify(replayAll().map((e) => e.result));
    expect(blob).not.toContain(AWS_KEY);
  });

  it('evaluates every tester sample without throwing and with a valid verdict', () => {
    for (const s of SAMPLES) {
      const r = evaluate(s.call, { context: { untrusted: s.untrusted ?? [] } });
      expect(['ALLOW', 'SANITIZE', 'BLOCK']).toContain(r.verdict);
    }
  });
});

describe('audit export', () => {
  it('emits valid, schema-tagged JSON with correct totals', () => {
    const entries = replayAll();
    const report = JSON.parse(toAuditJSON(entries, meta)) as ReturnType<typeof buildAuditReport>;
    expect(report.schema).toBe('agentwall.audit/v1');
    expect(report.policy.id).toBe(DEFAULT_POLICY.id);
    expect(report.summary.total).toBe(entries.length);
    expect(report.summary.allow + report.summary.sanitize + report.summary.block).toBe(entries.length);
    expect(report.summary.block).toBeGreaterThanOrEqual(4);
    expect(report.entries[0]?.findings[0]?.citations.length).toBeGreaterThan(0);
  });

  it('redacts secrets inside exported call arguments', () => {
    const json = toAuditJSON(replayAll(), meta);
    expect(json).not.toContain(AWS_KEY);
    expect(json).toContain('[REDACTED:aws_access_key_id]');
  });

  it('renders a readable Markdown report with rule ids, citations and diffs', () => {
    const md = toAuditMarkdown(replayAll(), meta);
    expect(md).toContain('# AgentWall Audit Report');
    expect(md).toContain('## Timeline');
    expect(md).toContain('`AW-TNT-002`');
    expect(md).toContain('CWE-89');
    expect(md).toContain('```diff');
    expect(md).not.toContain(AWS_KEY);
  });

  it('handles an empty session', () => {
    expect(toAuditMarkdown([], meta)).toContain('No tool calls were evaluated');
    expect(JSON.parse(toAuditJSON([], meta)).entries).toEqual([]);
  });
});
