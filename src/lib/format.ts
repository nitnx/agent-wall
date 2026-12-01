import type { Effect, Severity, Verdict } from '../engine/firewall';

export const verdictTone = (v: Verdict): 'allow' | 'sanitize' | 'block' =>
  v === 'ALLOW' ? 'allow' : v === 'SANITIZE' ? 'sanitize' : 'block';

export const effectTone = (e: Effect): 'allow' | 'sanitize' | 'block' | 'note' =>
  e === 'block' ? 'block' : e === 'sanitize' ? 'sanitize' : 'note';

export const severityRank: Record<Severity, number> = { low: 1, medium: 2, high: 3, critical: 4 };

export const TOOL_LABEL: Record<string, string> = {
  shell: 'Shell',
  sql: 'SQL',
  filesystem: 'Filesystem',
  http: 'HTTP',
  email: 'Email',
};

export function verdictGlyph(v: Verdict): string {
  return v === 'ALLOW' ? '\u2713' : v === 'SANITIZE' ? '\u25D0' : '\u2715';
}
