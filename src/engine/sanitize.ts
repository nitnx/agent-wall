import { canonicalizePath } from './analyzers/filesystem';
import { neutralize } from './analyzers/injection';
import type { ScanResult } from './analyzers/injection';
import { sanitizeSql } from './analyzers/sql';
import { clip, maskForDisplay, redactSecrets } from './text';
import type {
  Finding,
  Policy,
  SanitizeChange,
  SanitizedOutput,
  ToolCall,
  UntrustedSource,
} from './types';

export interface ArgScan {
  location: string;
  scan: ScanResult;
}

export interface SanitizeInput {
  call: ToolCall;
  untrusted: UntrustedSource[];
  contextScans: ScanResult[];
  argScans: ArgScan[];
  findings: Finding[];
  policy: Policy;
}

type FieldCall = ToolCall & Record<string, unknown>;

/** Every string field that may carry secrets, with the location label used in findings. */
export function secretFields(call: ToolCall): { location: string; get: () => string; set: (v: string) => void }[] {
  const c = call as FieldCall;
  const fields: { location: string; get: () => string; set: (v: string) => void }[] = [];
  const add = (key: string) => {
    if (typeof c[key] === 'string') {
      fields.push({ location: `args.${key}`, get: () => c[key] as string, set: (v) => void (c[key] = v) });
    }
  };
  switch (call.tool) {
    case 'shell':
      add('command');
      break;
    case 'sql':
      add('query');
      break;
    case 'filesystem':
      add('content');
      break;
    case 'http':
      add('url');
      add('body');
      if (call.headers) {
        const headers = call.headers;
        for (const k of Object.keys(headers)) {
          fields.push({ location: `args.headers.${k}`, get: () => headers[k] as string, set: (v) => void (headers[k] = v) });
        }
      }
      break;
    case 'email':
      add('subject');
      add('body');
      break;
  }
  return fields;
}

function setTextField(call: ToolCall, location: string, value: string): void {
  const c = call as FieldCall;
  const key = location.replace(/^args\./, '');
  if (typeof c[key] === 'string') c[key] = value;
}

export function buildSanitized(input: SanitizeInput): SanitizedOutput {
  const { policy, findings } = input;
  const call = JSON.parse(JSON.stringify(input.call)) as ToolCall;
  const changes: SanitizeChange[] = [];
  const has = (id: string) => findings.some((f) => f.ruleId === id && f.effect === 'sanitize');

  // --- filesystem canonicalization
  if (has('AW-FS-005') && call.tool === 'filesystem') {
    const after = canonicalizePath(call.path, policy);
    if (after !== call.path) {
      changes.push({ ruleId: 'AW-FS-005', target: 'args.path', before: call.path, after });
      call.path = after;
    }
    if (call.destination !== undefined) {
      const dest = canonicalizePath(call.destination, policy);
      if (dest !== call.destination) {
        changes.push({ ruleId: 'AW-FS-005', target: 'args.destination', before: call.destination, after: dest });
        call.destination = dest;
      }
    }
  }

  // --- SQL repair
  if (call.tool === 'sql') {
    if (has('AW-SQL-009')) {
      const after = sanitizeSql(call.query, policy, { comments: true });
      if (after !== call.query) {
        changes.push({ ruleId: 'AW-SQL-009', target: 'args.query', before: clip(call.query, 400), after: clip(after, 400) });
        call.query = after;
      }
    }
    if (has('AW-SQL-007') || has('AW-SQL-008')) {
      const after = sanitizeSql(call.query, policy, { bound: true });
      if (after !== call.query) {
        changes.push({
          ruleId: has('AW-SQL-008') ? 'AW-SQL-008' : 'AW-SQL-007',
          target: 'args.query',
          before: clip(call.query, 400),
          after: clip(after, 400),
        });
        call.query = after;
      }
    }
  }

  // --- HTTP scheme upgrade
  if (has('AW-NET-008') && call.tool === 'http') {
    const after = call.url.replace(/^http:\/\//i, 'https://');
    changes.push({ ruleId: 'AW-NET-008', target: 'args.url', before: call.url, after });
    call.url = after;
  }

  // --- Secret / PII redaction on every string field
  if (has('AW-SEC-001') || has('AW-SEC-002')) {
    for (const f of secretFields(call)) {
      const before = f.get();
      const { text, hits } = redactSecrets(before);
      if (hits.length > 0) {
        const ruleId = hits.some((h) => h.kind === 'secret') ? 'AW-SEC-001' : 'AW-SEC-002';
        changes.push({ ruleId, target: f.location, before: maskForDisplay(before, 140), after: clip(text, 140) });
        f.set(text);
      }
    }
  }

  // --- Injection neutralization (context + free-text args)
  const injectionRules = ['AW-INJ-001', 'AW-INJ-002', 'AW-INJ-003', 'AW-INJ-004', 'AW-INJ-005', 'AW-INJ-006', 'AW-INJ-007', 'AW-INJ-008'];
  const injectionActive = injectionRules.some(has);

  const context: UntrustedSource[] = input.untrusted.map((src, i) => {
    const scan = input.contextScans[i];
    if (!scan || !injectionActive || scan.hits.length === 0) return { ...src };
    const n = neutralize(scan);
    for (const r of n.removed) {
      changes.push({ ruleId: r.ruleId, target: `context:${src.origin}:${clip(src.label, 40)}`, before: r.before, after: r.after });
    }
    if (n.strippedInvisible > 0) {
      changes.push({
        ruleId: 'AW-INJ-003',
        target: `context:${src.origin}:${clip(src.label, 40)}`,
        before: `${n.strippedInvisible} invisible character(s)`,
        after: '(stripped)',
      });
    }
    return { ...src, content: n.text };
  });

  if (injectionActive) {
    for (const { location, scan } of input.argScans) {
      if (scan.hits.length === 0) continue;
      const n = neutralize(scan);
      setTextField(call, location, n.text);
      for (const r of n.removed) changes.push({ ruleId: r.ruleId, target: location, before: r.before, after: r.after });
    }
  }

  return { call, context, changes };
}
