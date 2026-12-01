import type { FirewallResult } from '../engine/firewall';
import type { Preset } from '../engine/presets';
import { verdictTone } from '../lib/format';

interface PresetListProps {
  presets: readonly Preset[];
  activeId: string | null;
  results: Record<string, FirewallResult[]>;
  onSelect: (id: string) => void;
}

export function PresetList({ presets, activeId, results, onSelect }: PresetListProps) {
  return (
    <section className="card presets" aria-labelledby="presets-h">
      <header className="card-head">
        <h2 id="presets-h">Attack replays</h2>
        <span className="muted small">pick a scenario</span>
      </header>
      <ul className="preset-list">
        {presets.map((p, idx) => {
          const active = p.id === activeId;
          const res = results[p.id] ?? [];
          return (
            <li key={p.id}>
              <button
                type="button"
                className={`preset ${active ? 'active' : ''} kind-${p.kind}`}
                aria-pressed={active}
                data-preset={p.id}
                onClick={() => onSelect(p.id)}
              >
                <span className="preset-top">
                  <span className="preset-num">{String(idx + 1).padStart(2, '0')}</span>
                  <span className={`kind-pill ${p.kind}`}>{p.kind === 'attack' ? 'Attack' : 'Control'}</span>
                  <span className="preset-badge">{p.badge}</span>
                </span>
                <span className="preset-title">{p.title}</span>
                <span className="preset-sub">{p.subtitle}</span>
                <span className="preset-trace" aria-label={`Verdicts per step: ${res.map((r) => r.verdict).join(', ')}`}>
                  {res.map((r, i) => (
                    <span key={i} className={`trace-dot tone-${verdictTone(r.verdict)}`} title={`Step ${i + 1}: ${r.verdict}`} />
                  ))}
                  <span className="trace-label">{res.length} steps</span>
                </span>
              </button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
