import { useState } from 'react';
import { DEFAULT_POLICY, clonePolicy, validatePolicy } from '../engine/firewall';
import type { Policy } from '../engine/firewall';

interface PolicyPanelProps {
  policy: Policy;
  onApply: (p: Policy) => void;
}

const WRITE_ROOT = '/workspace/out';

export function PolicyPanel({ policy, onApply }: PolicyPanelProps) {
  const [text, setText] = useState(() => JSON.stringify(policy, null, 2));
  const [errors, setErrors] = useState<string[]>([]);

  const push = (next: Policy) => {
    setText(JSON.stringify(next, null, 2));
    setErrors([]);
    onApply(next);
  };

  const mutate = (fn: (p: Policy) => void) => {
    const next = clonePolicy(policy);
    fn(next);
    push(next);
  };

  const onEdit = (value: string) => {
    setText(value);
    try {
      const parsed = validatePolicy(JSON.parse(value));
      if (parsed.ok) {
        setErrors([]);
        onApply(parsed.policy);
      } else {
        setErrors(parsed.errors);
      }
    } catch (e) {
      setErrors([`Invalid JSON: ${(e as Error).message}`]);
    }
  };

  const writesOn = policy.filesystem.writeRoots.includes(WRITE_ROOT);
  const postOn = policy.http.allowedMethods.map((m) => m.toUpperCase()).includes('POST');

  return (
    <section className="card policy" aria-labelledby="policy-h" data-testid="policy">
      <header className="card-head">
        <h2 id="policy-h">Least-privilege policy</h2>
        <span className="muted small mono">{policy.id}</span>
      </header>

      <div className="toggles">
        <label className="toggle">
          <input type="checkbox" checked={policy.strict} onChange={(e) => mutate((p) => void (p.strict = e.target.checked))} />
          <span className="switch" aria-hidden="true" />
          <span>
            <strong>Strict mode</strong>
            <small>Never auto-fix: anything that would be sanitized is blocked.</small>
          </span>
        </label>
        <label className="toggle">
          <input
            type="checkbox"
            checked={writesOn}
            onChange={(e) =>
              mutate((p) => {
                p.filesystem.writeRoots = e.target.checked ? [WRITE_ROOT] : [];
              })
            }
          />
          <span className="switch" aria-hidden="true" />
          <span>
            <strong>Allow writes to {WRITE_ROOT}</strong>
            <small>Grants one narrow write root. Everything else stays read-only.</small>
          </span>
        </label>
        <label className="toggle">
          <input
            type="checkbox"
            checked={postOn}
            onChange={(e) =>
              mutate((p) => {
                p.http.allowedMethods = e.target.checked ? ['GET', 'HEAD', 'POST'] : ['GET', 'HEAD'];
              })
            }
          />
          <span className="switch" aria-hidden="true" />
          <span>
            <strong>Allow POST to allowlisted hosts</strong>
            <small>Unknown hosts are still denied by default.</small>
          </span>
        </label>
      </div>

      <div className="field">
        <label htmlFor="policy-json">Policy JSON (live, validated)</label>
        <textarea
          id="policy-json"
          className="mono policy-json"
          rows={12}
          spellCheck={false}
          value={text}
          aria-invalid={errors.length > 0}
          aria-describedby="policy-status"
          onChange={(e) => onEdit(e.target.value)}
        />
      </div>
      <div id="policy-status" className={`policy-status ${errors.length ? 'bad' : 'ok'}`} role="status">
        {errors.length === 0 ? (
          'Policy valid and applied to every evaluation.'
        ) : (
          <ul>
            {errors.slice(0, 4).map((e) => (
              <li key={e}>{e}</li>
            ))}
          </ul>
        )}
      </div>
      <div className="actions">
        <button type="button" className="btn" onClick={() => push(clonePolicy(DEFAULT_POLICY))}>
          Reset to default
        </button>
      </div>
    </section>
  );
}
