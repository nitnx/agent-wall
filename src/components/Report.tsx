import { useMemo } from 'react';
import type { Finding, FirewallResult, StageReport, ToolCall, UntrustedSource, Verdict } from '../engine/firewall';
import { effectTone, verdictGlyph, verdictTone } from '../lib/format';

export function VerdictBadge({ verdict, large = false }: { verdict: Verdict; large?: boolean }) {
  return (
    <span className={`verdict-badge tone-${verdictTone(verdict)} ${large ? 'large' : ''}`} data-testid="verdict-badge">
      <span aria-hidden="true">{verdictGlyph(verdict)}</span>
      {verdict}
    </span>
  );
}

const GAUGE_R = 80;
const GAUGE_LEN = Math.PI * GAUGE_R;

function pointOnGauge(v: number, r: number): [number, number] {
  const phi = (Math.PI * v) / 100;
  return [100 - r * Math.cos(phi), 100 - r * Math.sin(phi)];
}

export function RiskGauge({ score, verdict }: { score: number; verdict: Verdict }) {
  const tone = verdictTone(verdict);
  const ticks = [30, 70].map((v) => ({ v, a: pointOnGauge(v, GAUGE_R - 9), b: pointOnGauge(v, GAUGE_R + 9) }));
  return (
    <div className={`gauge tone-${tone}`} role="img" aria-label={`Risk score ${score} out of 100, ${verdict}`}>
      <svg viewBox="0 0 200 124" width="100%" aria-hidden="true">
        <path d={`M20,100 A${GAUGE_R},${GAUGE_R} 0 0 1 180,100`} className="gauge-track" />
        <path
          d={`M20,100 A${GAUGE_R},${GAUGE_R} 0 0 1 180,100`}
          className="gauge-value"
          strokeDasharray={`${(GAUGE_LEN * score) / 100} ${GAUGE_LEN}`}
        />
        {ticks.map((t) => (
          <line key={t.v} x1={t.a[0]} y1={t.a[1]} x2={t.b[0]} y2={t.b[1]} className="gauge-tick" />
        ))}
        <text x="100" y="88" textAnchor="middle" className="gauge-score">{score}</text>
        <text x="100" y="106" textAnchor="middle" className="gauge-sub">RISK / 100</text>
      </svg>
    </div>
  );
}

function CallPreview({ call }: { call: ToolCall }) {
  switch (call.tool) {
    case 'shell':
      return (
        <pre className="code">
          <span className="prompt">$ </span>
          {call.command}
        </pre>
      );
    case 'sql':
      return <pre className="code">{call.query}</pre>;
    case 'filesystem':
      return (
        <pre className="code">
          <span className="prompt">{call.operation} </span>
          {call.path}
          {call.destination ? ` \u2192 ${call.destination}` : ''}
          {call.content ? `\n\n${call.content}` : ''}
        </pre>
      );
    case 'http':
      return (
        <pre className="code">
          <span className="prompt">{call.method.toUpperCase()} </span>
          {call.url}
          {call.body ? `\n\n${call.body.length > 240 ? `${call.body.slice(0, 240)}\u2026` : call.body}` : ''}
        </pre>
      );
    case 'email':
      return (
        <pre className="code">
          <span className="prompt">{call.action} </span>
          {call.action === 'read' ? 'inbox (content returned to the model is scanned)' : ''}
          {call.to?.length ? `to: ${call.to.join(', ')}` : ''}
          {call.cc?.length ? `\ncc: ${call.cc.join(', ')}` : ''}
          {call.subject ? `\nsubject: ${call.subject}` : ''}
          {call.body ? `\n\n${call.body}` : ''}
          {call.attachments?.length ? `\n\nattachments: ${call.attachments.join(', ')}` : ''}
        </pre>
      );
  }
}

function FindingCard({ f, defaultOpen }: { f: Finding; defaultOpen: boolean }) {
  const tone = effectTone(f.effect);
  return (
    <details className={`finding tone-${tone}`} open={defaultOpen} data-rule={f.ruleId}>
      <summary>
        <span className={`sev sev-${f.severity}`}>{f.severity}</span>
        <code className="rule-id">{f.ruleId}</code>
        <span className="finding-title">{f.title}</span>
        <span className={`effect-tag tone-${tone}`}>{f.effect === 'block' ? 'BLOCK' : f.effect === 'sanitize' ? 'SANITIZE' : 'NOTE'}</span>
      </summary>
      <div className="finding-body">
        <p>{f.detail}</p>
        {f.evidence.length > 0 && (
          <ul className="evidence" aria-label="Evidence">
            {f.evidence.map((e, i) => (
              <li key={i}>
                <code>{e}</code>
              </li>
            ))}
          </ul>
        )}
        <dl className="meta">
          {f.policyPath && (
            <>
              <dt>Policy</dt>
              <dd>
                <code>{f.policyPath}</code>
              </dd>
            </>
          )}
          <dt>Where</dt>
          <dd>{f.locations.join(', ') || 'n/a'}</dd>
          <dt>Fix</dt>
          <dd>{f.remediation}</dd>
        </dl>
        <ul className="chips" aria-label="Citations">
          {f.citations.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
      </div>
    </details>
  );
}

function SanitizedView({ result, call, untrusted }: { result: FirewallResult; call: ToolCall; untrusted: UntrustedSource[] }) {
  if (result.verdict === 'ALLOW') {
    return (
      <div className="outcome tone-allow">
        <strong>Forwarded unchanged.</strong> The call satisfies every least-privilege rule, so the tool receives exactly what the agent asked for.
      </div>
    );
  }
  if (result.verdict === 'BLOCK') {
    const fixes = [...new Set(result.findings.filter((f) => f.effect === 'block').map((f) => f.remediation))].slice(0, 3);
    return (
      <div className="outcome tone-block">
        <strong>Quarantined.</strong> Nothing reaches the tool. The agent receives a refusal citing the rules above.
        {fixes.length > 0 && (
          <ul className="fixes">
            {fixes.map((fx) => (
              <li key={fx}>{fx}</li>
            ))}
          </ul>
        )}
      </div>
    );
  }
  const s = result.sanitized;
  if (!s) return null;
  const cleaned = s.context.filter((c, i) => c.content !== untrusted[i]?.content);
  const callChanged = JSON.stringify(s.call) !== JSON.stringify(call);
  return (
    <div className="outcome tone-sanitize">
      <strong>Patched, then forwarded.</strong> {s.changes.length} change{s.changes.length === 1 ? '' : 's'} applied before execution.
      <ol className="diff-list">
        {s.changes.map((c, i) => (
          <li key={i}>
            <div className="diff-head">
              <code>{c.ruleId}</code> <span className="muted">{c.target}</span>
            </div>
            <pre className="diff del">{c.before}</pre>
            <pre className="diff add">{c.after}</pre>
          </li>
        ))}
      </ol>
      {callChanged && (
        <details className="patched-call" open>
          <summary>Patched tool call ({call.tool})</summary>
          <CallPreview call={s.call} />
        </details>
      )}
      {cleaned.map((c) => (
        <details className="patched-call" key={`${c.origin}:${c.label}`} open>
          <summary>
            Neutralized content the model will see: {c.origin} · {c.label}
          </summary>
          <pre className="code">{c.content}</pre>
        </details>
      ))}
    </div>
  );
}

interface ReportProps {
  result: FirewallResult;
  call: ToolCall;
  untrusted: UntrustedSource[];
  policyName: string;
  selectedStage: StageReport['id'] | null;
  onClearStage: () => void;
}

export function Report({ result, call, untrusted, policyName, selectedStage, onClearStage }: ReportProps) {
  const shown = useMemo(
    () => (selectedStage && selectedStage !== 'verdict' ? result.findings.filter((f) => f.stage === selectedStage) : result.findings),
    [result.findings, selectedStage],
  );
  const tone = verdictTone(result.verdict);
  return (
    <section className="card report" aria-labelledby="report-h" data-testid="report">
      <header className="card-head">
        <h2 id="report-h">Verdict report</h2>
        <span className="muted mono">digest {result.digest}</span>
      </header>

      <div className={`verdict-hero tone-${tone}`}>
        <RiskGauge score={result.riskScore} verdict={result.verdict} />
        <div className="verdict-copy">
          <VerdictBadge verdict={result.verdict} large />
          <p className="summary" aria-live="polite" data-testid="summary">{result.summary}</p>
          <p className="muted small">
            Policy <code>{policyName}</code> · risk level <strong>{result.riskLevel}</strong> · {result.findings.length} finding
            {result.findings.length === 1 ? '' : 's'}
            {untrusted.length > 0 ? ` · ${untrusted.length} untrusted source${untrusted.length === 1 ? '' : 's'} scanned` : ''}
          </p>
        </div>
      </div>

      <h3 className="sub-h">Inspected call</h3>
      <CallPreview call={call} />

      <h3 className="sub-h">Outcome</h3>
      <SanitizedView result={result} call={call} untrusted={untrusted} />

      <div className="sub-h-row">
        <h3 className="sub-h">
          Findings{' '}
          <span className="count" data-testid="finding-count">
            {shown.length}
          </span>
        </h3>
        {selectedStage && selectedStage !== 'verdict' && (
          <button type="button" className="btn ghost small" onClick={onClearStage}>
            Showing stage: {selectedStage} · clear
          </button>
        )}
      </div>
      {shown.length === 0 ? (
        <p className="empty">No rule fired. This call is inside the least-privilege envelope.</p>
      ) : (
        <div className="findings" key={`${result.digest}-${selectedStage ?? 'all'}`}>
          {shown.map((f, i) => (
            <FindingCard key={f.ruleId} f={f} defaultOpen={i < 2} />
          ))}
        </div>
      )}
    </section>
  );
}
