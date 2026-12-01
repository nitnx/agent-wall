import { useState } from 'react';
import { summarize } from '../engine/audit';
import type { AuditEntry } from '../engine/audit';
import { verdictTone } from '../lib/format';

interface AuditPanelProps {
  entries: AuditEntry[];
  usingFallback: boolean;
  onExportJson: () => void;
  onExportMd: () => void;
  onCopyMd: () => Promise<boolean>;
  onClear: () => void;
  preview: string;
}

export function AuditPanel({ entries, usingFallback, onExportJson, onExportMd, onCopyMd, onClear, preview }: AuditPanelProps) {
  const sum = summarize(entries);
  const [copied, setCopied] = useState<'idle' | 'ok' | 'fail'>('idle');
  return (
    <section className="card audit" aria-labelledby="audit-h" data-testid="audit">
      <header className="card-head">
        <h2 id="audit-h">Audit trail</h2>
        <span className="muted small">{usingFallback ? 'empty: exports include the current call' : `${sum.total} recorded`}</span>
      </header>

      <div className="audit-stats" aria-label="Audit totals">
        <div className="stat tone-allow"><b>{sum.allow}</b><span>ALLOW</span></div>
        <div className="stat tone-sanitize"><b>{sum.sanitize}</b><span>SANITIZE</span></div>
        <div className="stat tone-block"><b>{sum.block}</b><span>BLOCK</span></div>
        <div className="stat"><b>{sum.maxRisk}</b><span>MAX RISK</span></div>
      </div>

      <div className="actions wrap">
        <button type="button" className="btn primary" onClick={onExportJson} data-testid="export-json">
          Export JSON
        </button>
        <button type="button" className="btn primary" onClick={onExportMd} data-testid="export-md">
          Export Markdown
        </button>
        <button
          type="button"
          className="btn"
          onClick={async () => {
            setCopied((await onCopyMd()) ? 'ok' : 'fail');
            setTimeout(() => setCopied('idle'), 1800);
          }}
        >
          {copied === 'ok' ? 'Copied \u2713' : copied === 'fail' ? 'Copy failed' : 'Copy Markdown'}
        </button>
        <button type="button" className="btn ghost" onClick={onClear} disabled={entries.length === 0}>
          Clear log
        </button>
      </div>

      {entries.length === 0 ? (
        <p className="empty">
          Step through a replay or press <em>Log to audit trail</em> in the tester. Each decision is recorded with its digest,
          findings, citations and sanitization diff.
        </p>
      ) : (
        <div className="table-wrap">
          <table className="audit-table">
            <thead>
              <tr>
                <th scope="col">#</th>
                <th scope="col">Verdict</th>
                <th scope="col">Risk</th>
                <th scope="col">Scenario</th>
                <th scope="col">Digest</th>
              </tr>
            </thead>
            <tbody>
              {[...entries].reverse().map((e) => (
                <tr key={e.seq}>
                  <td className="mono">{e.seq}</td>
                  <td>
                    <span className={`pill tone-${verdictTone(e.result.verdict)}`}>{e.result.verdict}</span>
                  </td>
                  <td className="mono">{e.result.riskScore}</td>
                  <td>{e.scenario}</td>
                  <td className="mono dim">{e.result.digest.slice(0, 8)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <details className="preview">
        <summary>Preview Markdown export</summary>
        <pre className="code tall">{preview}</pre>
      </details>
    </section>
  );
}
