import { useCallback, useEffect, useMemo, useState } from 'react';
import { AuditPanel } from './components/AuditPanel';
import { Pipeline } from './components/Pipeline';
import { PolicyPanel } from './components/PolicyPanel';
import { PresetList } from './components/PresetList';
import { Replay } from './components/Replay';
import { Report, VerdictBadge } from './components/Report';
import { Tester, draftFromSample } from './components/Tester';
import type { TesterDraft } from './components/Tester';
import { toAuditJSON, toAuditMarkdown } from './engine/audit';
import type { AuditEntry } from './engine/audit';
import { DEFAULT_POLICY, RULE_LIST, evaluate } from './engine/firewall';
import type { FirewallResult, Policy, StageReport, ToolCall, UntrustedSource } from './engine/firewall';
import { PRESETS, SAMPLES } from './engine/presets';
import type { Sample } from './engine/presets';
import { copyText, downloadText } from './lib/download';
import { useReducedMotion } from './lib/useReducedMotion';

type Source = { kind: 'preset'; presetId: string; step: number } | { kind: 'custom' };

const STEP_MS = 3600;
const REPO_URL = 'https://github.com/nitnx/agent-wall';

function Logo() {
  return (
    <svg className="logo" viewBox="0 0 64 64" aria-hidden="true">
      <defs>
        <linearGradient id="aw-logo" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#5eead4" />
          <stop offset="1" stopColor="#3b82f6" />
        </linearGradient>
      </defs>
      <path d="M32 7 53 15v16c0 12.500-8.500 21-21 26C19.500 52 11 43.500 11 31V15Z" fill="rgba(94,234,212,0.08)" stroke="url(#aw-logo)" strokeWidth="3.500" strokeLinejoin="round" />
      <path d="M21 33h8l3.500-10 5 17 3.500-7h5" fill="none" stroke="url(#aw-logo)" strokeWidth="3.500" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export default function App() {
  const reducedMotion = useReducedMotion();
  const [policy, setPolicy] = useState<Policy>(DEFAULT_POLICY);
  const [source, setSource] = useState<Source>({ kind: 'preset', presetId: PRESETS[0]!.id, step: 0 });
  const [draft, setDraft] = useState<TesterDraft>(() => draftFromSample(SAMPLES.find((s) => s.id === 'sh-curl-sh') ?? SAMPLES[0]!, 0));
  const [playing, setPlaying] = useState(false);
  const [animKey, setAnimKey] = useState(0);
  const [log, setLog] = useState<AuditEntry[]>([]);
  const [stage, setStage] = useState<StageReport['id'] | null>(null);

  // ---- derived evaluation state -------------------------------------------------------------
  const presetResults = useMemo(
    () =>
      Object.fromEntries(
        PRESETS.map((p) => [p.id, p.steps.map((s) => evaluate(s.call, { policy, context: { untrusted: s.untrusted } }))]),
      ) as Record<string, FirewallResult[]>,
    [policy],
  );

  const draftUntrusted = useMemo<UntrustedSource[]>(
    () => (draft.content.trim() ? [{ origin: draft.origin, label: draft.label.trim() || draft.origin, content: draft.content }] : []),
    [draft.origin, draft.label, draft.content],
  );

  const preset = source.kind === 'preset' ? PRESETS.find((p) => p.id === source.presetId) : undefined;
  const stepIndex = source.kind === 'preset' ? source.step : 0;
  const step = preset?.steps[stepIndex];

  const activeCall: ToolCall = step ? step.call : draft.call;
  const activeUntrusted: UntrustedSource[] = step ? step.untrusted : draftUntrusted;
  const scenario = preset && step ? `${preset.title} \u00b7 step ${stepIndex + 1}: ${step.label}` : 'Custom payload';

  const result = useMemo(
    () => evaluate(activeCall, { policy, context: { untrusted: activeUntrusted } }),
    [activeCall, activeUntrusted, policy],
  );

  // ---- audit log ----------------------------------------------------------------------------
  const record = useCallback((label: string, call: ToolCall, untrusted: UntrustedSource[], res: FirewallResult) => {
    setLog((prev) => {
      const last = prev[prev.length - 1];
      if (last && last.result.digest === res.digest && last.scenario === label) return prev;
      return [
        ...prev,
        {
          seq: prev.length + 1,
          at: new Date().toISOString(),
          scenario: label,
          call,
          untrustedLabels: untrusted.map((u) => `${u.origin}: ${u.label}`),
          result: res,
        },
      ];
    });
  }, []);

  // ---- navigation ---------------------------------------------------------------------------
  const goStep = useCallback(
    (presetId: string, i: number) => {
      const p = PRESETS.find((x) => x.id === presetId);
      const s = p?.steps[i];
      const res = presetResults[presetId]?.[i];
      if (!p || !s || !res) return;
      setSource({ kind: 'preset', presetId, step: i });
      setStage(null);
      setAnimKey((k) => k + 1);
      record(`${p.title} \u00b7 step ${i + 1}: ${s.label}`, s.call, s.untrusted, res);
    },
    [presetResults, record],
  );

  const selectPreset = (id: string) => {
    setPlaying(false);
    goStep(id, 0);
  };

  /** Make sure the step currently on screen is in the audit trail before moving on. */
  const recordActive = () => record(scenario, activeCall, activeUntrusted, result);

  const onTogglePlay = () => {
    if (!preset) return;
    if (playing) {
      setPlaying(false);
      return;
    }
    if (stepIndex >= preset.steps.length - 1) goStep(preset.id, 0);
    else {
      recordActive();
      setAnimKey((k) => k + 1);
    }
    setPlaying(true);
  };

  useEffect(() => {
    if (!playing || !preset) return;
    const t = setTimeout(() => {
      if (stepIndex < preset.steps.length - 1) goStep(preset.id, stepIndex + 1);
      else setPlaying(false);
    }, STEP_MS);
    return () => clearTimeout(t);
  }, [playing, preset, stepIndex, goStep]);

  // Stop autoplay when the last step has been shown for a while.
  useEffect(() => {
    if (playing && preset && stepIndex >= preset.steps.length - 1) {
      const t = setTimeout(() => setPlaying(false), 400);
      return () => clearTimeout(t);
    }
  }, [playing, preset, stepIndex]);

  // ---- tester -------------------------------------------------------------------------------
  const onDraftChange = (next: TesterDraft) => {
    setDraft(next);
    setSource({ kind: 'custom' });
    setPlaying(false);
  };

  const onLoadSample = (sample: Sample) => {
    setDraft(draftFromSample(sample, draft.rev + 1));
    setSource({ kind: 'custom' });
    setPlaying(false);
    setStage(null);
    setAnimKey((k) => k + 1);
  };

  const onLogDraft = () => {
    const res = evaluate(draft.call, { policy, context: { untrusted: draftUntrusted } });
    setSource({ kind: 'custom' });
    record('Custom payload', draft.call, draftUntrusted, res);
  };

  const openInTester = () => {
    if (!step) return;
    const first = step.untrusted[0];
    setDraft({ call: step.call, origin: first?.origin ?? 'email', label: first?.label ?? '', content: first?.content ?? '', rev: draft.rev + 1 });
    setSource({ kind: 'custom' });
    setPlaying(false);
  };

  // ---- export -------------------------------------------------------------------------------
  const usingFallback = log.length === 0;
  const exportEntries = useMemo<AuditEntry[]>(
    () =>
      usingFallback
        ? [
            {
              seq: 1,
              at: new Date().toISOString(),
              scenario,
              call: activeCall,
              untrustedLabels: activeUntrusted.map((u) => `${u.origin}: ${u.label}`),
              result,
            },
          ]
        : log,
    [usingFallback, log, result, scenario],
  );
  const meta = () => ({ generatedAt: new Date().toISOString(), policy });
  const stamp = () => new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const preview = useMemo(
    () => toAuditMarkdown(exportEntries, { generatedAt: exportEntries[exportEntries.length - 1]?.at ?? 'n/a', policy }),
    [exportEntries, policy],
  );

  const exportJson = () => downloadText(`agentwall-audit-${stamp()}.json`, 'application/json', toAuditJSON(exportEntries, meta()));
  const exportMd = () => downloadText(`agentwall-audit-${stamp()}.md`, 'text/markdown', toAuditMarkdown(exportEntries, meta()));
  const copyMd = () => copyText(toAuditMarkdown(exportEntries, meta()));

  const heroStats = [
    { k: String(RULE_LIST.length), v: 'cited rules' },
    { k: '5', v: 'tool surfaces' },
    { k: '0', v: 'network calls' },
    { k: '100%', v: 'deterministic' },
  ];

  return (
    <div className="app">
      <a className="skip" href="#main">Skip to the firewall</a>
      <header className="topbar">
        <div className="brand">
          <Logo />
          <div>
            <h1>AgentWall</h1>
            <p>Deterministic firewall for AI agent tool calls</p>
          </div>
        </div>
        <ul className="badges" aria-label="Properties">
          <li>Offline</li>
          <li>Zero API keys</li>
          <li>Same input, same verdict</li>
        </ul>
        <a className="gh" href={REPO_URL} target="_blank" rel="noreferrer noopener">
          GitHub {'\u2197'}
        </a>
      </header>

      <section className="hero" aria-label="About AgentWall">
        <div>
          <p className="eyebrow">Track · AI / Agentic Systems / Cybersecurity / Dev Tools</p>
          <h2 className="hero-title">
            The model can be talked into anything.
            <br />
            <span className="grad">The tool call still has to get past the wall.</span>
          </h2>
          <p className="hero-sub">
            AgentWall sits between an agent and its tools. It inspects every shell, SQL, filesystem, HTTP and email call against a
            least-privilege policy, hunts for indirect prompt injection in the content the agent ingested, and answers with{' '}
            <b className="t-allow">ALLOW</b>, <b className="t-sanitize">SANITIZE</b> or <b className="t-block">BLOCK</b>, with the rule, the
            policy key and the standard behind it.
          </p>
        </div>
        <dl className="hero-stats">
          {heroStats.map((s) => (
            <div key={s.v}>
              <dt>{s.v}</dt>
              <dd>{s.k}</dd>
            </div>
          ))}
        </dl>
      </section>

      <main id="main" className="layout">
        <aside className="side">
          <PresetList
            presets={PRESETS}
            activeId={source.kind === 'preset' ? source.presetId : null}
            results={presetResults}
            onSelect={selectPreset}
          />
          <section className="card how" aria-labelledby="how-h">
            <header className="card-head">
              <h2 id="how-h">How a call is judged</h2>
            </header>
            <ol className="how-list">
              <li><b>Canonicalize.</b> Decode %-escapes, ~, ../, comments and Unicode tricks so rules see the real call.</li>
              <li><b>Policy.</b> Check the call against filesystem, shell, SQL, HTTP and email least-privilege rules.</li>
              <li><b>Injection scan.</b> Scan ingested content and free-text args for hidden or encoded directives.</li>
              <li><b>Taint link.</b> If poisoned content steered the call, a side effect is refused.</li>
              <li><b>Verdict.</b> Noisy-OR risk score, banded so 0-29 allows, 30-69 sanitizes, 70+ blocks.</li>
            </ol>
          </section>
        </aside>

        <div className="main-col">
          <section className="card pipeline-card" aria-labelledby="pipe-h" data-testid="pipeline-card">
            <header className="card-head wrap">
              <div>
                <h2 id="pipe-h">Tool-call interception pipeline</h2>
                <p className="muted small scenario" data-testid="scenario">{scenario}</p>
              </div>
              <div className="head-actions">
                <VerdictBadge verdict={result.verdict} />
                <button type="button" className="btn small" onClick={() => setAnimKey((k) => k + 1)}>
                  Replay animation
                </button>
                {step && (
                  <button type="button" className="btn small" onClick={openInTester}>
                    Open in tester
                  </button>
                )}
              </div>
            </header>
            <div className="pipeline-scroll">
              <Pipeline
                result={result}
                call={activeCall}
                untrusted={activeUntrusted}
                animKey={animKey}
                reducedMotion={reducedMotion}
                selectedStage={stage}
                onSelectStage={(id) => setStage((cur) => (cur === id ? null : id))}
              />
            </div>
            {preset ? (
              <Replay
                preset={preset}
                stepIndex={stepIndex}
                results={presetResults[preset.id] ?? []}
                playing={playing}
                onSelectStep={(i) => {
                  setPlaying(false);
                  goStep(preset.id, i);
                }}
                onTogglePlay={onTogglePlay}
                onNext={() => {
                  recordActive();
                  goStep(preset.id, Math.min(stepIndex + 1, preset.steps.length - 1));
                }}
                onRestart={() => {
                  setPlaying(false);
                  goStep(preset.id, 0);
                }}
              />
            ) : (
              <p className="narration custom-note">
                <span className="eyebrow">Custom payload</span>
                The pipeline is driven by the tester below and updates as you type. Click a stage node to filter the findings to that
                stage, or pick an attack replay on the left to watch a full trajectory.
              </p>
            )}
          </section>

          <div className="workbench">
            <Tester
              draft={draft}
              isActive={source.kind === 'custom'}
              onChange={onDraftChange}
              onLoadSample={onLoadSample}
              onLog={onLogDraft}
              onReplay={() => setAnimKey((k) => k + 1)}
            />
            <Report
              result={result}
              call={activeCall}
              untrusted={activeUntrusted}
              policyName={policy.name}
              selectedStage={stage}
              onClearStage={() => setStage(null)}
            />
          </div>

          <div className="workbench">
            <PolicyPanel policy={policy} onApply={setPolicy} />
            <AuditPanel
              entries={log}
              usingFallback={usingFallback}
              onExportJson={exportJson}
              onExportMd={exportMd}
              onCopyMd={copyMd}
              onClear={() => setLog([])}
              preview={preview}
            />
          </div>
        </div>
      </main>

      <footer className="footer">
        <span>
          AgentWall · MIT licensed · runs entirely in your browser: no network calls, no API keys, no telemetry.
        </span>
        <span className="muted">
          Heuristic defense in depth, not a guarantee. Pair it with sandboxing and human approval for irreversible actions.
        </span>
      </footer>
    </div>
  );
}
