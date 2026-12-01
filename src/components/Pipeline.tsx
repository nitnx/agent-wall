import { useEffect, useMemo, useRef, useState } from 'react';
import type { FirewallResult, StageReport, ToolCall, UntrustedSource, Verdict } from '../engine/firewall';

/**
 * Interactive Tool-Call Interception Pipeline.
 *
 * A packet travels agent -> canonicalize -> policy -> injection scan -> taint link -> verdict,
 * then branches to ALLOW / SANITIZE / BLOCK. Each node lights up as the packet reaches it
 * and takes the colour of the stage status the engine reported.
 */

interface PipelineProps {
  result: FirewallResult;
  call: ToolCall;
  untrusted: UntrustedSource[];
  /** Bump to replay the packet animation. */
  animKey: number;
  reducedMotion: boolean;
  /** Called when the user clicks a stage so the report can scroll/focus its findings. */
  onSelectStage?: (id: StageReport['id']) => void;
  selectedStage?: StageReport['id'] | null;
}

const VIEW_W = 1000;
const VIEW_H = 480;
const ROW_Y = 240;
const NODE_H = 104;
const NODE_W = 118;
const NODE_Y = ROW_Y - NODE_H / 2;
const STAGE_X = [150, 290, 430, 570];
const STAGE_IDS: StageReport['id'][] = ['ingest', 'policy', 'injection', 'taint'];
const DIAMOND_X = 770;
const OUT_X = 872;
const OUT_W = 118;
const OUT_H = 72;
const OUT_Y: Record<Verdict, number> = { ALLOW: 64, SANITIZE: ROW_Y, BLOCK: 416 };

const COLOR = {
  pass: '#34d399',
  note: '#60a5fa',
  sanitize: '#fbbf24',
  block: '#fb7185',
  idle: '#2b3544',
  packet: '#5eead4',
} as const;

const VERDICT_COLOR: Record<Verdict, string> = { ALLOW: COLOR.pass, SANITIZE: COLOR.sanitize, BLOCK: COLOR.block };

const STATUS_TEXT: Record<StageReport['status'], string> = {
  pass: 'CLEAR',
  note: 'NOTE',
  sanitize: 'SANITIZE',
  block: 'BLOCK',
};

const STAGE_TITLE: Record<string, [string, string]> = {
  ingest: ['Canonicalize', 'decode \u00b7 normalize'],
  policy: ['Policy', 'least privilege'],
  injection: ['Injection Scan', 'context + args'],
  taint: ['Taint Link', 'provenance'],
};

function shortCall(call: ToolCall): string {
  switch (call.tool) {
    case 'shell':
      return 'shell.exec';
    case 'sql':
      return 'sql.query';
    case 'filesystem':
      return `fs.${call.operation}`;
    case 'http':
      return `http.${call.method.toLowerCase()}`;
    case 'email':
      return `email.${call.action}`;
  }
}

function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}\u2026` : s;
}

const DIAMOND_RIGHT = DIAMOND_X + 56;

/** Path segment from the diamond's right vertex to an output node. */
function branchSegment(verdict: Verdict): string {
  const y = OUT_Y[verdict];
  if (verdict === 'SANITIZE') return `H${OUT_X}`;
  return `C${DIAMOND_RIGHT + 26},${ROW_Y} ${DIAMOND_RIGHT + 20},${y} ${OUT_X},${y}`;
}

const branchPath = (verdict: Verdict) => `M${DIAMOND_RIGHT},${ROW_Y} ${branchSegment(verdict)}`;

function Icon({ kind, x, y, color }: { kind: string; x: number; y: number; color: string }) {
  const common = { fill: 'none', stroke: color, strokeWidth: 1.7, strokeLinecap: 'round', strokeLinejoin: 'round' } as const;
  return (
    <g transform={`translate(${x},${y})`} aria-hidden="true">
      {kind === 'ingest' && <path {...common} d="M-7,-5 L-12,0 L-7,5 M7,-5 L12,0 L7,5 M2,-8 L-2,8" />}
      {kind === 'policy' && <path {...common} d="M0,-10 L9,-6 V1 C9,7 4,10 0,12 C-4,10 -9,7 -9,1 V-6 Z" />}
      {kind === 'injection' && (
        <>
          <circle {...common} cx={-2} cy={-2} r={6.5} />
          <path {...common} d="M3,3 L10,10" />
        </>
      )}
      {kind === 'taint' && (
        <>
          <path {...common} d="M-8,6 L0,-7 L8,5" />
          <circle {...common} cx={-8} cy={6} r={2.6} />
          <circle {...common} cx={0} cy={-7} r={2.6} />
          <circle {...common} cx={8} cy={5} r={2.6} />
        </>
      )}
      {kind === 'agent' && (
        <>
          <rect {...common} x={-10} y={-7} width={20} height={15} rx={3.5} />
          <circle {...common} cx={-4} cy={0} r={1.6} />
          <circle {...common} cx={4} cy={0} r={1.6} />
          <path {...common} d="M0,-7 V-11 M-4,12 H4" />
        </>
      )}
      {kind === 'source' && <path {...common} d="M-10,-7 H10 V7 H-10 Z M-10,-7 L0,1 L10,-7" />}
    </g>
  );
}

export function Pipeline({ result, call, untrusted, animKey, reducedMotion, onSelectStage, selectedStage }: PipelineProps) {
  const { verdict } = result;
  const stageById = useMemo(() => new Map(result.stages.map((s) => [s.id, s])), [result.stages]);

  const fullPath = `M126,${ROW_Y} H${DIAMOND_RIGHT} ${branchSegment(verdict)}`;

  // reached: number of milestones the packet has passed (4 stages, diamond, output).
  const FINISHED = 6;
  const [reached, setReached] = useState<number>(reducedMotion ? FINISHED : 0);
  const pathRef = useRef<SVGPathElement>(null);
  const trailRef = useRef<SVGPathElement>(null);
  const dotRef = useRef<SVGCircleElement>(null);
  const glowRef = useRef<SVGCircleElement>(null);
  const verdictRef = useRef<Verdict>(verdict);
  useEffect(() => {
    verdictRef.current = verdict;
  });

  // Only an explicit replay (animKey) restarts the packet; live edits just recolour the nodes.
  useEffect(() => {
    const path = pathRef.current;
    const trail = trailRef.current;
    const dot = dotRef.current;
    const glow = glowRef.current;
    if (reducedMotion || !path || !trail || !dot || !glow || typeof path.getTotalLength !== 'function') {
      setReached(FINISHED);
      return;
    }
    const len = path.getTotalLength();
    const DURATION = 2600;
    const milestones = [...STAGE_X.map((x) => x + NODE_W / 2), DIAMOND_X];
    let raf = 0;
    let last = -1;
    const start = performance.now();
    trail.setAttribute('stroke-dasharray', `${len} ${len}`);
    setReached(0);
    const ease = (t: number) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);
    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / DURATION);
      const p = path.getPointAtLength(ease(t) * len);
      dot.setAttribute('cx', String(p.x));
      dot.setAttribute('cy', String(p.y));
      glow.setAttribute('cx', String(p.x));
      glow.setAttribute('cy', String(p.y));
      trail.setAttribute('stroke-dashoffset', String(len - ease(t) * len));
      const pastDiamond = p.x >= DIAMOND_X;
      const color = pastDiamond ? VERDICT_COLOR[verdictRef.current] : COLOR.packet;
      dot.setAttribute('fill', color);
      glow.setAttribute('fill', color);
      trail.setAttribute('stroke', color);
      const count = milestones.filter((m) => p.x >= m - 40).length + (t >= 1 ? 1 : 0);
      if (count !== last) {
        last = count;
        setReached(count);
      }
      if (t < 1) raf = requestAnimationFrame(tick);
      else {
        dot.setAttribute('opacity', '0');
        glow.setAttribute('opacity', '0');
      }
    };
    dot.setAttribute('opacity', '1');
    glow.setAttribute('opacity', '0.28');
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [animKey, reducedMotion]);

  const finished = reached >= FINISHED;
  const diamondLit = reached >= 5;
  const outputsLit = finished;
  const vColor = VERDICT_COLOR[verdict];
  const patchCount = result.sanitized?.changes.length ?? 0;
  const source = untrusted[0];

  const desc = `Verdict ${verdict}, risk ${result.riskScore} of 100. ${result.stages
    .filter((s) => s.id !== 'verdict')
    .map((s) => `${s.label}: ${s.status === 'pass' ? 'clear' : s.status}`)
    .join('. ')}.`;

  return (
    <div className="pipeline-wrap">
      <svg
        className="pipeline-svg"
        viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
        role="img"
        aria-labelledby="aw-pipe-title aw-pipe-desc"
        data-testid="pipeline"
        data-verdict={verdict}
      >
        <title id="aw-pipe-title">Tool-call interception pipeline for {shortCall(call)}</title>
        <desc id="aw-pipe-desc">{desc}</desc>
        <defs>
          <marker id="aw-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M0,0 L10,5 L0,10 z" fill="#4a5668" />
          </marker>
          <filter id="aw-glow" x="-40%" y="-40%" width="180%" height="180%">
            <feGaussianBlur stdDeviation="6" result="b" />
            <feMerge>
              <feMergeNode in="b" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <linearGradient id="aw-node" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="#141c27" />
            <stop offset="1" stopColor="#0d131b" />
          </linearGradient>
          <pattern id="aw-grid" width="24" height="24" patternUnits="userSpaceOnUse">
            <path d="M24,0 H0 V24" fill="none" stroke="rgba(148,163,184,0.05)" strokeWidth="1" />
          </pattern>
        </defs>

        <rect x="0" y="0" width={VIEW_W} height={VIEW_H} fill="url(#aw-grid)" />

        {/* Route taken by the packet; sits under every node so labels stay legible */}
        <path ref={pathRef} d={fullPath} fill="none" stroke="none" />
        {!reducedMotion && (
          <path key={`trail-${animKey}`} ref={trailRef} d={fullPath} fill="none" stroke={COLOR.packet} strokeWidth={2.4} strokeLinecap="round" strokeDasharray="0 9999" opacity={0.55} />
        )}

        {/* Untrusted source feeding the agent and the injection scanner */}
        <g className="src-node">
          <rect x={10} y={24} width={120} height={72} rx={12} fill="url(#aw-node)" stroke={source ? '#7c5a2a' : '#2b3544'} strokeDasharray="4 4" />
          <Icon kind="source" x={30} y={44} color={source ? '#f59e0b' : '#566174'} />
          <text x={46} y={48} className="t-eyebrow" fill={source ? '#f59e0b' : '#566174'}>UNTRUSTED</text>
          <text x={70} y={72} className="t-small" textAnchor="middle" fill={source ? '#c9d3e0' : '#566174'}>
            {source ? truncate(`${source.origin}: ${source.label}`, 19) : 'none ingested'}
          </text>
          <text x={70} y={87} className="t-tiny" textAnchor="middle" fill="#6b7789">
            {untrusted.length > 1 ? `+${untrusted.length - 1} more source${untrusted.length > 2 ? 's' : ''}` : ' '}
          </text>
        </g>
        <path d={`M70,96 V${NODE_Y}`} className="link-dashed" markerEnd="url(#aw-arrow)" />
        <path
          d={`M130,60 H${STAGE_X[2]! + NODE_W / 2} V${NODE_Y}`}
          className={`link-dashed ${source ? 'link-hot' : ''}`}
          markerEnd="url(#aw-arrow)"
        />
        <text x={STAGE_X[1]! + NODE_W / 2 + 6} y={52} className="t-tiny" fill={source ? '#b58a4a' : '#566174'}>
          untrusted content is scanned before the model sees it
        </text>

        {/* Agent */}
        <g>
          <rect x={14} y={NODE_Y} width={112} height={NODE_H} rx={14} fill="url(#aw-node)" stroke="#2b3544" />
          <Icon kind="agent" x={70} y={NODE_Y + 28} color="#9fb0c6" />
          <text x={70} y={NODE_Y + 62} className="t-title" textAnchor="middle">LLM Agent</text>
          <text x={70} y={NODE_Y + 80} className="t-mono" textAnchor="middle" fill={COLOR.packet}>{shortCall(call)}</text>
        </g>

        {/* Static connectors */}
        {[126, ...STAGE_X.map((x) => x + NODE_W)].map((x, i) => {
          const toX = i < STAGE_X.length ? STAGE_X[i]! : DIAMOND_X - 56;
          return <path key={x} d={`M${x},${ROW_Y} H${toX}`} className="link" markerEnd="url(#aw-arrow)" />;
        })}

        {/* Stage nodes */}
        {STAGE_IDS.map((id, i) => {
          const stage = stageById.get(id);
          const status = stage?.status ?? 'pass';
          const lit = reached > i;
          const color = lit ? COLOR[status] : COLOR.idle;
          const x = STAGE_X[i]!;
          const [title, caption] = STAGE_TITLE[id] as [string, string];
          const selected = selectedStage === id;
          return (
            <g
              key={id}
              className={`stage-node ${lit ? 'lit' : 'unlit'} status-${status} ${selected ? 'selected' : ''}`}
              data-stage={id}
              data-status={status}
              tabIndex={onSelectStage ? 0 : undefined}
              role={onSelectStage ? 'button' : undefined}
              aria-label={`${title}: ${stage ? stage.caption : 'clear'}, status ${status}`}
              aria-pressed={onSelectStage ? selected : undefined}
              onClick={() => onSelectStage?.(id)}
              onKeyDown={(e) => {
                if (onSelectStage && (e.key === 'Enter' || e.key === ' ')) {
                  e.preventDefault();
                  onSelectStage(id);
                }
              }}
            >
              <rect
                className="frame"
                x={x}
                y={NODE_Y}
                width={NODE_W}
                height={NODE_H}
                rx={14}
                fill="url(#aw-node)"
                stroke={color}
                strokeWidth={lit && status !== 'pass' ? 1.8 : 1.2}
                filter={lit && (status === 'block' || status === 'sanitize') ? 'url(#aw-glow)' : undefined}
              />
              <text x={x + 12} y={NODE_Y + 20} className="t-index" fill={color}>{String(i + 1).padStart(2, '0')}</text>
              <Icon kind={id} x={x + NODE_W - 22} y={NODE_Y + 22} color={color} />
              <text x={x + NODE_W / 2} y={NODE_Y + 54} className="t-title" textAnchor="middle">{title}</text>
              <text x={x + NODE_W / 2} y={NODE_Y + 70} className="t-small" textAnchor="middle" fill="#7d8aa0">
                {lit ? (stage?.caption ?? 'clear') : caption}
              </text>
              <rect x={x + 14} y={NODE_Y + NODE_H - 28} width={NODE_W - 28} height={18} rx={9} fill={lit ? `${color}22` : '#161e29'} stroke={lit ? `${color}66` : '#222c3a'} />
              <text x={x + NODE_W / 2} y={NODE_Y + NODE_H - 15} className="t-pill" textAnchor="middle" fill={lit ? color : '#566174'}>
                {lit ? STATUS_TEXT[status] : 'PENDING'}
              </text>
            </g>
          );
        })}

        {/* Verdict diamond */}
        <g className={`verdict-node ${diamondLit ? 'lit' : 'unlit'}`} data-verdict={verdict}>
          <polygon
            points={`${DIAMOND_X},${ROW_Y - 56} ${DIAMOND_X + 56},${ROW_Y} ${DIAMOND_X},${ROW_Y + 56} ${DIAMOND_X - 56},${ROW_Y}`}
            fill="url(#aw-node)"
            stroke={diamondLit ? vColor : COLOR.idle}
            strokeWidth={2}
            filter={diamondLit ? 'url(#aw-glow)' : undefined}
          />
          <text x={DIAMOND_X} y={ROW_Y - 4} className="t-eyebrow" textAnchor="middle" fill="#7d8aa0">VERDICT</text>
          <text x={DIAMOND_X} y={ROW_Y + 16} className="t-verdict" textAnchor="middle" fill={diamondLit ? vColor : '#566174'}>
            {diamondLit ? verdict : '\u2026'}
          </text>
          <text x={DIAMOND_X} y={ROW_Y + 84} className="t-mono" textAnchor="middle" fill={diamondLit ? vColor : '#566174'}>
            RISK {diamondLit ? result.riskScore : '--'}/100
          </text>
        </g>

        {/* Branches */}
        {(['ALLOW', 'SANITIZE', 'BLOCK'] as Verdict[]).map((v) => {
          const active = v === verdict;
          return (
            <path
              key={v}
              d={branchPath(v)}
              className={`link ${active && diamondLit ? 'link-active' : ''}`}
              style={active && diamondLit ? { stroke: VERDICT_COLOR[v] } : undefined}
              markerEnd="url(#aw-arrow)"
              opacity={active ? 1 : 0.45}
            />
          );
        })}

        {/* Outputs */}
        {(['ALLOW', 'SANITIZE', 'BLOCK'] as Verdict[]).map((v) => {
          const active = v === verdict && outputsLit;
          const c = VERDICT_COLOR[v];
          const y = OUT_Y[v] - OUT_H / 2;
          const isVerdict = v === verdict;
          const sub =
            v === 'ALLOW'
              ? 'executes as-is'
              : v === 'SANITIZE'
                ? isVerdict
                  ? `${patchCount} patch${patchCount === 1 ? '' : 'es'} applied`
                  : 'patched call runs'
                : 'quarantined';
          const foot = v === 'BLOCK' ? 'never reaches tool' : 'tool executes';
          return (
            <g key={v} className={`out-node ${active ? 'lit' : 'unlit'}`} data-out={v} opacity={active ? 1 : v === verdict ? 0.6 : 0.4}>
              <rect
                x={OUT_X}
                y={y}
                width={OUT_W}
                height={OUT_H}
                rx={12}
                fill="url(#aw-node)"
                stroke={active ? c : COLOR.idle}
                strokeWidth={active ? 2 : 1.2}
                filter={active ? 'url(#aw-glow)' : undefined}
              />
              <text x={OUT_X + OUT_W / 2} y={y + 25} className="t-title" textAnchor="middle" fill={active ? c : '#8392a8'}>{v}</text>
              <text x={OUT_X + OUT_W / 2} y={y + 43} className="t-small" textAnchor="middle" fill="#9aa8bb">{sub}</text>
              <text x={OUT_X + OUT_W / 2} y={y + 59} className="t-tiny" textAnchor="middle" fill="#6b7789">{foot}</text>
            </g>
          );
        })}

        {/* Packet dot (the geometry path and trail are drawn beneath the nodes) */}
        {!reducedMotion && (
          <g key={`dot-${animKey}`} pointerEvents="none">
            <circle ref={glowRef} r={13} cx={126} cy={ROW_Y} fill={COLOR.packet} opacity={0} />
            <circle ref={dotRef} r={5.5} cx={126} cy={ROW_Y} fill={COLOR.packet} opacity={0} />
          </g>
        )}
      </svg>
    </div>
  );
}
