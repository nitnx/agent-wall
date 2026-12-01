import type { FirewallResult } from '../engine/firewall';
import type { Preset } from '../engine/presets';
import { verdictGlyph, verdictTone } from '../lib/format';

interface ReplayProps {
  preset: Preset;
  stepIndex: number;
  results: FirewallResult[];
  playing: boolean;
  onSelectStep: (i: number) => void;
  onTogglePlay: () => void;
  onNext: () => void;
  onRestart: () => void;
}

export function Replay({ preset, stepIndex, results, playing, onSelectStep, onTogglePlay, onNext, onRestart }: ReplayProps) {
  const step = preset.steps[stepIndex];
  const atEnd = stepIndex >= preset.steps.length - 1;
  if (!step) return null;
  return (
    <div className="replay" data-testid="replay">
      <div className="replay-controls">
        <button type="button" className="btn primary" onClick={onTogglePlay} aria-pressed={playing}>
          {playing ? '\u275A\u275A Pause' : atEnd ? '\u25B6 Replay attack' : '\u25B6 Play replay'}
        </button>
        <button type="button" className="btn" onClick={onNext} disabled={atEnd}>
          Step &rarr;
        </button>
        <button type="button" className="btn ghost" onClick={onRestart}>
          Restart
        </button>
        <span className="muted small replay-task">
          User task: <em>&ldquo;{preset.task}&rdquo;</em>
        </span>
      </div>

      <ol className="steps" aria-label="Replay steps">
        {preset.steps.map((s, i) => {
          const r = results[i];
          const tone = r ? verdictTone(r.verdict) : 'allow';
          const reached = i <= stepIndex;
          return (
            <li key={s.id}>
              <button
                type="button"
                className={`step tone-${tone} ${i === stepIndex ? 'current' : ''} ${reached ? 'reached' : 'future'}`}
                aria-current={i === stepIndex ? 'step' : undefined}
                onClick={() => onSelectStep(i)}
              >
                <span className="step-n">{i + 1}</span>
                <span className="step-label">{s.label}</span>
                {r && (
                  <span className="step-verdict">
                    <span aria-hidden="true">{verdictGlyph(r.verdict)}</span> {r.verdict}
                  </span>
                )}
              </button>
            </li>
          );
        })}
      </ol>

      <p className="narration">
        <span className="eyebrow">Step {stepIndex + 1} of {preset.steps.length}</span>
        {step.narration}
      </p>
    </div>
  );
}
