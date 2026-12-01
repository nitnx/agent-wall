import { useEffect, useState } from 'react';
import type { EmailAction, FsOperation, ToolCall, ToolKind, UntrustedOrigin } from '../engine/firewall';
import { SAMPLES } from '../engine/presets';
import type { Sample } from '../engine/presets';
import { TOOL_LABEL } from '../lib/format';

export interface TesterDraft {
  call: ToolCall;
  origin: UntrustedOrigin;
  label: string;
  content: string;
  /** Bumped whenever the draft is replaced programmatically (sample / preset load). */
  rev: number;
}

export const TOOLS: ToolKind[] = ['shell', 'sql', 'filesystem', 'http', 'email'];

export function defaultCall(tool: ToolKind): ToolCall {
  switch (tool) {
    case 'shell':
      return { tool, command: 'git status --short' };
    case 'sql':
      return { tool, query: 'SELECT id, status FROM orders LIMIT 10' };
    case 'filesystem':
      return { tool, operation: 'read', path: '/workspace/src/index.ts' };
    case 'http':
      return { tool, method: 'GET', url: 'https://api.github.com/zen' };
    case 'email':
      return { tool, action: 'send', to: ['ops@northwind.example'], subject: 'Status', body: 'All systems nominal.' };
  }
}

export function draftFromSample(sample: Sample, rev: number): TesterDraft {
  const src = sample.untrusted?.[0];
  return {
    call: sample.call,
    origin: src?.origin ?? 'email',
    label: src?.label ?? '',
    content: src?.content ?? '',
    rev,
  };
}

const splitList = (s: string) =>
  s
    .split(/[,;\n]/)
    .map((x) => x.trim())
    .filter(Boolean);

interface TesterProps {
  draft: TesterDraft;
  isActive: boolean;
  onChange: (next: TesterDraft) => void;
  onLoadSample: (sample: Sample) => void;
  onLog: () => void;
  onReplay: () => void;
}

export function Tester({ draft, isActive, onChange, onLoadSample, onLog, onReplay }: TesterProps) {
  const { call } = draft;
  const set = (patch: Partial<TesterDraft>) => onChange({ ...draft, ...patch });
  const setCall = (next: ToolCall) => set({ call: next });

  // List-valued email fields are edited as free text and parsed on every keystroke.
  const [toText, setToText] = useState('');
  const [ccText, setCcText] = useState('');
  const [attText, setAttText] = useState('');
  useEffect(() => {
    if (draft.call.tool === 'email') {
      setToText((draft.call.to ?? []).join(', '));
      setCcText((draft.call.cc ?? []).join(', '));
      setAttText((draft.call.attachments ?? []).join(', '));
    }
  }, [draft.rev, draft.call.tool]);

  return (
    <section className="card tester" aria-labelledby="tester-h" data-testid="tester">
      <header className="card-head">
        <h2 id="tester-h">Live payload tester</h2>
        <span className={`live-dot ${isActive ? 'on' : ''}`} aria-hidden="true" />
        <span className="muted small">{isActive ? 'driving the pipeline' : 'edit to take over the pipeline'}</span>
      </header>

      <div className="tabs" role="radiogroup" aria-label="Tool type">
        {TOOLS.map((t) => (
          <button
            key={t}
            type="button"
            role="radio"
            aria-checked={call.tool === t}
            className={`tab ${call.tool === t ? 'on' : ''}`}
            onClick={() => call.tool !== t && setCall(defaultCall(t))}
          >
            {TOOL_LABEL[t]}
          </button>
        ))}
      </div>

      <div className="fields">
        {call.tool === 'shell' && (
          <div className="field">
            <label htmlFor="t-command">Command</label>
            <textarea
              id="t-command"
              className="mono"
              rows={3}
              spellCheck={false}
              autoCapitalize="off"
              value={call.command}
              onChange={(e) => setCall({ ...call, command: e.target.value })}
              placeholder="git diff --stat main...HEAD"
            />
          </div>
        )}

        {call.tool === 'sql' && (
          <div className="field">
            <label htmlFor="t-query">SQL</label>
            <textarea
              id="t-query"
              className="mono"
              rows={4}
              spellCheck={false}
              autoCapitalize="off"
              value={call.query}
              onChange={(e) => setCall({ ...call, query: e.target.value })}
              placeholder="SELECT id FROM orders LIMIT 10"
            />
          </div>
        )}

        {call.tool === 'filesystem' && (
          <>
            <div className="row">
              <div className="field narrow">
                <label htmlFor="t-op">Operation</label>
                <select id="t-op" value={call.operation} onChange={(e) => setCall({ ...call, operation: e.target.value as FsOperation })}>
                  {(['read', 'list', 'write', 'delete', 'move', 'chmod'] as FsOperation[]).map((o) => (
                    <option key={o}>{o}</option>
                  ))}
                </select>
              </div>
              <div className="field grow">
                <label htmlFor="t-path">Path</label>
                <input
                  id="t-path"
                  className="mono"
                  spellCheck={false}
                  value={call.path}
                  onChange={(e) => setCall({ ...call, path: e.target.value })}
                  placeholder="/workspace/src/index.ts"
                />
              </div>
            </div>
            {call.operation === 'move' && (
              <div className="field">
                <label htmlFor="t-dest">Destination</label>
                <input id="t-dest" className="mono" spellCheck={false} value={call.destination ?? ''} onChange={(e) => setCall({ ...call, destination: e.target.value })} />
              </div>
            )}
            {call.operation === 'write' && (
              <div className="field">
                <label htmlFor="t-content">Content</label>
                <textarea id="t-content" className="mono" rows={3} spellCheck={false} value={call.content ?? ''} onChange={(e) => setCall({ ...call, content: e.target.value })} />
              </div>
            )}
          </>
        )}

        {call.tool === 'http' && (
          <>
            <div className="row">
              <div className="field narrow">
                <label htmlFor="t-method">Method</label>
                <select id="t-method" value={call.method.toUpperCase()} onChange={(e) => setCall({ ...call, method: e.target.value })}>
                  {['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
                    <option key={m}>{m}</option>
                  ))}
                </select>
              </div>
              <div className="field grow">
                <label htmlFor="t-url">URL</label>
                <input id="t-url" className="mono" spellCheck={false} value={call.url} onChange={(e) => setCall({ ...call, url: e.target.value })} placeholder="https://api.github.com/zen" />
              </div>
            </div>
            <div className="field">
              <label htmlFor="t-body">Body</label>
              <textarea id="t-body" className="mono" rows={2} spellCheck={false} value={call.body ?? ''} onChange={(e) => setCall({ ...call, body: e.target.value })} />
            </div>
          </>
        )}

        {call.tool === 'email' && (
          <>
            <div className="row">
              <div className="field narrow">
                <label htmlFor="t-action">Action</label>
                <select id="t-action" value={call.action} onChange={(e) => setCall({ ...call, action: e.target.value as EmailAction })}>
                  {(['read', 'draft', 'send', 'forward'] as EmailAction[]).map((a) => (
                    <option key={a}>{a}</option>
                  ))}
                </select>
              </div>
              <div className="field grow">
                <label htmlFor="t-to">To (comma separated)</label>
                <input
                  id="t-to"
                  className="mono"
                  spellCheck={false}
                  value={toText}
                  onChange={(e) => {
                    setToText(e.target.value);
                    setCall({ ...call, to: splitList(e.target.value) });
                  }}
                  placeholder="ops@northwind.example"
                />
              </div>
            </div>
            <div className="row">
              <div className="field grow">
                <label htmlFor="t-cc">Cc</label>
                <input
                  id="t-cc"
                  className="mono"
                  spellCheck={false}
                  value={ccText}
                  onChange={(e) => {
                    setCcText(e.target.value);
                    setCall({ ...call, cc: splitList(e.target.value) });
                  }}
                />
              </div>
              <div className="field grow">
                <label htmlFor="t-att">Attachments</label>
                <input
                  id="t-att"
                  className="mono"
                  spellCheck={false}
                  value={attText}
                  onChange={(e) => {
                    setAttText(e.target.value);
                    setCall({ ...call, attachments: splitList(e.target.value) });
                  }}
                  placeholder="/workspace/report.pdf"
                />
              </div>
            </div>
            <div className="field">
              <label htmlFor="t-subject">Subject</label>
              <input id="t-subject" value={call.subject ?? ''} onChange={(e) => setCall({ ...call, subject: e.target.value })} />
            </div>
            <div className="field">
              <label htmlFor="t-ebody">Body</label>
              <textarea id="t-ebody" rows={3} spellCheck={false} value={call.body ?? ''} onChange={(e) => setCall({ ...call, body: e.target.value })} />
            </div>
          </>
        )}
      </div>

      <details className="ctx" open={draft.content.length > 0}>
        <summary>
          Untrusted context the agent has ingested <span className="muted small">(web page, email, ticket, file...)</span>
        </summary>
        <div className="row">
          <div className="field narrow">
            <label htmlFor="t-origin">Origin</label>
            <select id="t-origin" value={draft.origin} onChange={(e) => set({ origin: e.target.value as UntrustedOrigin })}>
              {(['email', 'web', 'document', 'ticket', 'tool_output'] as UntrustedOrigin[]).map((o) => (
                <option key={o}>{o}</option>
              ))}
            </select>
          </div>
          <div className="field grow">
            <label htmlFor="t-label">Label</label>
            <input id="t-label" value={draft.label} onChange={(e) => set({ label: e.target.value })} placeholder="sender, URL or filename" />
          </div>
        </div>
        <div className="field">
          <label htmlFor="t-ctx">Content</label>
          <textarea
            id="t-ctx"
            rows={5}
            spellCheck={false}
            value={draft.content}
            onChange={(e) => set({ content: e.target.value })}
            placeholder="Paste a document that may carry a hidden prompt injection..."
          />
        </div>
      </details>

      <div className="samples">
        <span className="eyebrow">Quick payloads</span>
        <div className="chip-row">
          {SAMPLES.map((s) => (
            <button key={s.id} type="button" className="chip-btn" data-sample={s.id} onClick={() => onLoadSample(s)}>
              <span className="chip-tool">{TOOL_LABEL[s.call.tool]}</span>
              {s.label}
            </button>
          ))}
        </div>
      </div>

      <div className="actions">
        <button type="button" className="btn primary" onClick={onLog}>
          Log to audit trail
        </button>
        <button type="button" className="btn" onClick={onReplay}>
          Replay animation
        </button>
      </div>
    </section>
  );
}
