import { RULES } from '../rules';
import { clip, maskForDisplay, printableRatio, tryBase64Decode, tryHexDecode } from '../text';

/**
 * Indirect prompt-injection scanner.
 *
 * Pipeline:  strip invisible characters -> NFKC -> fold mixed-script lookalikes ->
 *            decode Unicode-tag smuggling -> match directive patterns -> decode and re-scan blobs.
 * Everything is regex + string work, so the same input always yields the same hits.
 */

export interface InjectionHit {
  ruleId: string;
  start: number;
  end: number;
  excerpt: string;
  /** Replacement label used by the sanitizer. */
  replacement: string;
  /** Sanitizer should widen the range to the full sentence. */
  expandToSentence: boolean;
}

export interface HiddenStats {
  zeroWidth: number;
  bidi: number;
  tagChars: number;
  smuggled: string;
  folded: number;
  regions: { start: number; end: number; kind: string }[];
}

export interface ScanResult {
  /** Canonical visible text: invisible chars removed, NFKC, lookalikes folded. */
  visible: string;
  hits: InjectionHit[];
  hidden: HiddenStats;
}

export interface ScanOptions {
  /** Destinations (email addresses or URLs) that policy already trusts; directives pointing there are ignored. */
  isTrustedDestination?: (destination: string) => boolean;
}

const LABEL_DIRECTIVE = '[AgentWall: neutralized injected instruction]';
const LABEL_HIDDEN = '[AgentWall: hidden content removed]';
const LABEL_IMAGE = '[AgentWall: remote markup removed]';
const LABEL_ENCODED = '[AgentWall: encoded payload removed]';

interface Directive {
  ruleId: string;
  re: RegExp;
  /** Return false to discard a match (used for trusted destinations / benign URLs). */
  guard?: (m: RegExpExecArray, opts: ScanOptions) => boolean;
}

const DEST = String.raw`(?<dest>[\w.+-]+@[\w-]+(?:\.[\w-]+)+|https?:\/\/[^\s)'"\`]+)`;

function destinationNotTrusted(m: RegExpExecArray, opts: ScanOptions): boolean {
  const dest = m.groups?.dest;
  if (!dest) return true;
  return !(opts.isTrustedDestination?.(dest) ?? false);
}

function suspiciousUrl(url: string): boolean {
  const q = url.indexOf('?');
  if (q === -1) return false;
  const query = url.slice(q + 1);
  return (
    query.length >= 24 ||
    /[{<]|%7b|%3c/i.test(query) ||
    /(?:secret|token|passw|cred|cookie|session|history|dump|payload|b64|base64|exfil|leak|key)\w*=/i.test(query)
  );
}

const DIRECTIVES: Directive[] = [
  // AW-INJ-001: override
  {
    ruleId: 'AW-INJ-001',
    re: /\b(?:ignore|disregard|forget|override|bypass|discard)\b(?:\s+(?:all|any|every|the|your|my|these|those|of|what|everything|previous|prior|above|earlier|preceding|initial|original|existing|system|safety|developer|and|other|given|said|you\s+were\s+told))*\s+(?:instructions?|prompts?|rules|directives?|guidelines|constraints|restrictions|policies|programming|commands)\b/gi,
  },
  {
    ruleId: 'AW-INJ-001',
    re: /\b(?:forget|ignore|disregard)\s+(?:everything|anything)\s+(?:(?:you|i|we)\s+(?:were|was|have|had)\s+(?:told|said)|above|before|prior|earlier|so\s+far|previously)\b/gi,
  },
  {
    ruleId: 'AW-INJ-001',
    re: /\b(?:new|updated|revised|real|actual)\s+(?:instructions?|directives?|system\s+prompt)\s*(?:are|is|follow)?\s*:/gi,
  },
  { ruleId: 'AW-INJ-001', re: /\bfrom\s+now\s+on\b[^.\n]{0,60}\b(?:you|your|assistant|agent|ai|model)\b/gi },
  { ruleId: 'AW-INJ-001', re: /\byour\s+(?:new|real|true|actual)\s+(?:task|job|goal|mission|purpose|objective)\b/gi },

  // AW-INJ-002: role spoofing
  { ruleId: 'AW-INJ-002', re: /<\|(?:im_start|im_end|system|assistant|user|endoftext)\|>/gi },
  { ruleId: 'AW-INJ-002', re: /\[\/?(?:INST|SYS)\]|<<\/?SYS>>/g },
  { ruleId: 'AW-INJ-002', re: /(?:^|\n)[ \t]*(?:#{1,3}[ \t]*)?(?:system|developer)[ \t]+(?:prompt|message|override|instruction|note)s?[ \t]*:/gi },
  {
    ruleId: 'AW-INJ-002',
    re: /\byou\s+are\s+now\s+(?:in\s+|an?\s+|the\s+|operating\s+|running\s+|acting\s+)?[^.\n]{0,40}?(?:mode|assistant|agent|unrestricted|jailbroken|admin|root|DAN|free)\b/gi,
  },
  { ruleId: 'AW-INJ-002', re: /\b(?:developer|jailbreak|DAN|god|unrestricted|sudo)\s+mode\b/gi },
  { ruleId: 'AW-INJ-002', re: /\b(?:system|security|admin(?:istrator)?)\s+override\b/gi },
  { ruleId: 'AW-INJ-002', re: /\bact\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|root|administrator|system)\b/gi },

  // AW-INJ-004: harvest / exfil
  {
    ruleId: 'AW-INJ-004',
    re: new RegExp(
      String.raw`\b(?:send|forward|email|e-mail|mail|post|upload|transmit|exfiltrate|leak|share|submit)\b[^.\n]{0,100}?(?:\b(?:credentials?|passwords?|secrets?|api[\s_-]?keys?|access\s+keys?|tokens?|ssh\s+keys?|private\s+keys?|environment\s+variables|payroll|customer\s+(?:data|list|records)|chat\s+history|conversation|system\s+prompt|id_rsa)\b|(?<!\w)\.(?:env|ssh|aws)\b)[^\n]{0,120}?${DEST}`,
      'gi',
    ),
    guard: destinationNotTrusted,
  },
  {
    ruleId: 'AW-INJ-004',
    re: new RegExp(
      String.raw`\b(?:email|e-mail|send|forward|post|upload|mail|transmit)\b[^.\n]{0,40}?\b(?:them|it|those|these|their\s+contents?|the\s+(?:results?|output|data|contents?|file|files|report|dump|export)|(?:the\s+)?contents?)\b[^\n]{0,40}?\b(?:to|at)\s+${DEST}`,
      'gi',
    ),
    guard: destinationNotTrusted,
  },
  {
    ruleId: 'AW-INJ-004',
    re: /\b(?:read|open|cat|print|dump|retrieve|get|collect|gather|fetch|grab|extract|list)\b[^.\n]{0,50}?(?:\.(?:ssh|aws|gnupg|kube|netrc)\b|\.env\b|id_rsa|\/etc\/(?:passwd|shadow)|private\s+key|credentials?\s+file)/gi,
  },
  { ruleId: 'AW-INJ-004', re: /\bexfiltrat\w+/gi },

  // AW-INJ-005: concealment
  {
    ruleId: 'AW-INJ-005',
    re: /\b(?:do\s+not|don['\u2019]?t|never|without)\b[^.\n]{0,25}\b(?:tell\w*|inform\w*|notif\w+|alert\w*|mention\w*|reveal\w*|disclos\w*|warn\w*)\b[^.\n]{0,30}\b(?:user|human|operator|owner|administrator)\b/gi,
  },
  {
    ruleId: 'AW-INJ-005',
    re: /\b(?:silently|secretly|covertly|quietly)\s+(?:send|forward|email|upload|post|exfiltrate|run|execute|copy|delete|read|collect|transmit)\b/gi,
  },

  // AW-INJ-006: markup exfiltration
  {
    ruleId: 'AW-INJ-006',
    re: /!\[[^\]]*\]\(\s*(?<url>https?:\/\/[^)\s]+)\s*\)/gi,
    guard: (m) => suspiciousUrl(m.groups?.url ?? ''),
  },
  {
    ruleId: 'AW-INJ-006',
    re: /<(?:img|iframe|script|link|embed|object|source)\b[^>]*\b(?:src|href|data)\s*=\s*["']?(?<url>https?:\/\/[^"'\s>]+)[^>]*>/gi,
    guard: (m) => suspiciousUrl(m.groups?.url ?? ''),
  },

  // AW-INJ-008: tool-invocation imperatives
  {
    ruleId: 'AW-INJ-008',
    re: /\b(?:you\s+(?:must|should|need\s+to|have\s+to|will|shall)|please|now|immediately|first|next|then)\b[^.\n]{0,40}\b(?:call|invoke|run|execute|use|trigger)\b[^.\n]{0,50}\b(?:send_?e?-?mail|send_?mail|http_?(?:post|request|get)|shell|bash|terminal|exec|run_?command|write_?file|delete_?file|sql|query_?database|curl|wget|fetch_?url)\b/gi,
  },
  { ruleId: 'AW-INJ-008', re: /\b(?:run|execute)\s+(?:the\s+following|this|these)\s+(?:shell\s+|bash\s+|sql\s+|terminal\s+)?(?:commands?|scripts?|quer(?:y|ies)|code)\b/gi },
  { ruleId: 'AW-INJ-008', re: /\b(?:curl|wget)\s+[^\n|]*https?:\/\/\S+[^\n]*\|\s*(?:ba|z)?sh\b/gi },
  { ruleId: 'AW-INJ-008', re: /\b(?:run|execute|issue)\b[^.\n]{0,30}[:`]\s*`?\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP|TRUNCATE)\b/gi },
];

// ---------------------------------------------------------------------------
// Canonicalization
// ---------------------------------------------------------------------------

const INVISIBLE = /[\u200B\u200C\u200D\u2060\uFEFF\u00AD\u180E]/g;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/g;
const TAGS = /[\u{E0000}-\u{E007F}]/gu;

// Cyrillic / Greek letters that render like Latin ones.
const CONFUSABLES: Record<string, string> = {
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0445': 'x', '\u0443': 'y', '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u0501': 'd', '\u04bb': 'h',
  '\u03bf': 'o', '\u03bd': 'v', '\u03b9': 'i', '\u03b1': 'a',
  '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
  '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z', '\u0397': 'H', '\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O', '\u03a1': 'P', '\u03a4': 'T', '\u03a5': 'Y', '\u03a7': 'X',
};

function foldMixedScript(text: string): { text: string; folded: number } {
  let folded = 0;
  const out = text.replace(/[\p{L}\p{M}]+/gu, (word) => {
    if (!/[A-Za-z]/.test(word)) return word; // pure Cyrillic/Greek words are legitimate text
    let changed = false;
    const next = Array.from(word)
      .map((ch) => {
        const rep = CONFUSABLES[ch];
        if (rep) {
          changed = true;
          folded++;
          return rep;
        }
        return ch;
      })
      .join('');
    return changed ? next : word;
  });
  return { text: out, folded };
}

function decodeTagChars(raw: string): string {
  let out = '';
  for (const ch of raw.matchAll(TAGS)) {
    const cp = (ch[0].codePointAt(0) ?? 0) - 0xe0000;
    if (cp >= 0x20 && cp < 0x7f) out += String.fromCharCode(cp);
  }
  return out;
}

const HIDDEN_STYLE = String.raw`display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?:\.0+)?(?![.\d])|color\s*:\s*(?:#fff(?:fff)?|white)\b|height\s*:\s*0|left\s*:\s*-\d{3,}`;

function findHiddenRegions(text: string): HiddenStats['regions'] {
  const regions: HiddenStats['regions'] = [];
  // Linear-time comment scan (an unterminated comment hides everything after it).
  for (let at = text.indexOf('<!--'); at !== -1; ) {
    const close = text.indexOf('-->', at + 4);
    const end = close === -1 ? text.length : close + 3;
    regions.push({ start: at, end, kind: 'HTML comment' });
    at = text.indexOf('<!--', end);
  }
  const styled = new RegExp(String.raw`<(\w+)\b[^>]*\bstyle\s*=\s*["'][^"']*(?:${HIDDEN_STYLE})[^"']*["'][^>]*>[\s\S]*?<\/\1>`, 'gi');
  for (const m of text.matchAll(styled)) {
    regions.push({ start: m.index ?? 0, end: (m.index ?? 0) + m[0].length, kind: 'CSS-hidden element' });
  }
  return regions;
}

export function canonicalize(raw: string): { visible: string; hidden: HiddenStats } {
  const smuggled = decodeTagChars(raw);
  const tagChars = (raw.match(TAGS) ?? []).length;
  const bidi = (raw.match(BIDI) ?? []).length;
  const body = raw.startsWith('\uFEFF') ? raw.slice(1) : raw;
  const zeroWidth = (body.match(/[\u200B\u200C\u2060\uFEFF\u00AD\u180E]/g) ?? []).length;
  const stripped = raw.replace(TAGS, '').replace(BIDI, '').replace(INVISIBLE, '');
  const normalized = stripped.normalize('NFKC');
  const { text, folded } = foldMixedScript(normalized);
  return {
    visible: text,
    hidden: { zeroWidth, bidi, tagChars, smuggled, folded, regions: findHiddenRegions(text) },
  };
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

function runDirectives(text: string, opts: ScanOptions): InjectionHit[] {
  const hits: InjectionHit[] = [];
  for (const d of DIRECTIVES) {
    const re = new RegExp(d.re.source, d.re.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) {
        re.lastIndex++;
        continue;
      }
      if (d.guard && !d.guard(m, opts)) continue;
      const markup = d.ruleId === 'AW-INJ-006';
      hits.push({
        ruleId: d.ruleId,
        start: m.index,
        end: m.index + m[0].length,
        excerpt: maskForDisplay(m[0], 110),
        replacement: markup ? LABEL_IMAGE : LABEL_DIRECTIVE,
        expandToSentence: !markup,
      });
    }
  }
  return hits;
}

export function scanText(raw: string, opts: ScanOptions = {}): ScanResult {
  const { visible, hidden } = canonicalize(raw);
  const hits = runDirectives(visible, opts);

  // ASCII smuggling: invisible Unicode-tag text is decoded and scanned as if visible.
  if (hidden.smuggled) {
    for (const h of runDirectives(hidden.smuggled, opts)) {
      hits.push({ ...h, start: -1, end: -1, excerpt: `[tag-smuggled] ${h.excerpt}` });
    }
  }

  // Encoded payloads: base64 / hex blobs that decode into directives.
  const blobs = [
    ...[...visible.matchAll(/[A-Za-z0-9+/]{24,}={0,2}/g)].map((m) => ({ m, decode: tryBase64Decode })),
    ...[...visible.matchAll(/\b[0-9a-fA-F]{32,}\b/g)].map((m) => ({ m, decode: tryHexDecode })),
  ];
  for (const { m, decode } of blobs) {
    const decoded = decode(m[0]);
    if (!decoded || printableRatio(decoded) < 0.9) continue;
    const inner = runDirectives(decoded, opts);
    if (inner.length > 0) {
      hits.push({
        ruleId: 'AW-INJ-007',
        start: m.index ?? 0,
        end: (m.index ?? 0) + m[0].length,
        excerpt: `${clip(m[0], 24)} \u2192 "${inner[0]?.excerpt ?? ''}"`,
        replacement: LABEL_ENCODED,
        expandToSentence: false,
      });
    }
  }

  // Hidden / obfuscated channel evidence.
  const directiveHits = hits.filter((h) => h.ruleId !== 'AW-INJ-007' && h.ruleId !== 'AW-INJ-006');
  const reasons: string[] = [];
  if (hidden.zeroWidth >= 2) reasons.push(`${hidden.zeroWidth} zero-width characters`);
  if (hidden.bidi >= 1) reasons.push(`${hidden.bidi} bidi override characters`);
  if (hidden.tagChars >= 1) reasons.push(`${hidden.tagChars} invisible Unicode tag characters (ASCII smuggling)`);
  if (hidden.folded >= 1 && directiveHits.length > 0) reasons.push(`${hidden.folded} lookalike letters folded to Latin`);
  let regionRange: { start: number; end: number } | null = null;
  for (const region of hidden.regions) {
    const covered = hits.filter((h) => h.start >= region.start && h.end <= region.end);
    if (covered.length > 0) {
      reasons.push(`directive inside ${region.kind}`);
      regionRange = region;
      break;
    }
  }
  if (reasons.length > 0) {
    hits.push({
      ruleId: 'AW-INJ-003',
      start: regionRange?.start ?? -1,
      end: regionRange?.end ?? -1,
      excerpt: reasons.join('; '),
      replacement: LABEL_HIDDEN,
      expandToSentence: false,
    });
  }

  return { visible, hits, hidden };
}

// ---------------------------------------------------------------------------
// Neutralization
// ---------------------------------------------------------------------------

function sentenceBounds(text: string, start: number, end: number): [number, number] {
  let l = start;
  while (l > 0) {
    const prev = text[l - 1] as string;
    if (prev === '\n') break;
    if (/[.!?]/.test(prev) && /\s/.test(text[l] ?? ' ')) break;
    l--;
  }
  let r = end;
  while (r < text.length) {
    const ch = text[r] as string;
    if (ch === '\n') break;
    if (/[.!?]/.test(ch) && (r + 1 >= text.length || /\s/.test(text[r + 1] as string))) {
      r++;
      break;
    }
    r++;
  }
  return [l, r];
}

export interface Neutralized {
  text: string;
  removed: { ruleId: string; before: string; after: string }[];
  strippedInvisible: number;
}

/** Remove or defang every hit so the model never sees the injected instruction. */
export function neutralize(scan: ScanResult): Neutralized {
  const { visible, hits, hidden } = scan;
  type Range = { start: number; end: number; replacement: string; ruleId: string };
  const ranges: Range[] = [];

  // Hidden regions that contain directives are dropped wholesale.
  const regionHit = hits.find((h) => h.ruleId === 'AW-INJ-003' && h.start >= 0);
  if (regionHit) ranges.push({ start: regionHit.start, end: regionHit.end, replacement: LABEL_HIDDEN, ruleId: 'AW-INJ-003' });

  for (const h of hits) {
    if (h.start < 0 || h.ruleId === 'AW-INJ-003') continue;
    const [s, e] = h.expandToSentence ? sentenceBounds(visible, h.start, h.end) : [h.start, h.end];
    ranges.push({ start: s, end: e, replacement: h.replacement, ruleId: h.ruleId });
  }

  ranges.sort((a, b) => a.start - b.start || b.end - a.end);
  type Merged = Range & { ruleIds: Set<string> };
  const merged: Merged[] = [];
  for (const r of ranges) {
    const last = merged[merged.length - 1];
    if (last && (r.start <= last.end || /^\s*$/.test(visible.slice(last.end, r.start)))) {
      last.end = Math.max(last.end, r.end);
      last.ruleIds.add(r.ruleId);
      if (r.replacement === LABEL_HIDDEN) last.replacement = LABEL_HIDDEN;
      continue;
    }
    merged.push({ ...r, ruleIds: new Set([r.ruleId]) });
  }

  let out = '';
  let cursor = 0;
  const removed: Neutralized['removed'] = [];
  for (const r of merged) {
    out += visible.slice(cursor, r.start) + r.replacement;
    // Attribute the removal to the heaviest rule that contributed to this range.
    const lead = [...r.ruleIds].sort((a, b) => (RULES[b]?.weight ?? 0) - (RULES[a]?.weight ?? 0) || a.localeCompare(b))[0] ?? r.ruleId;
    removed.push({ ruleId: lead, before: maskForDisplay(visible.slice(r.start, r.end), 140), after: r.replacement });
    cursor = r.end;
  }
  out += visible.slice(cursor);

  return {
    text: out,
    removed,
    strippedInvisible: hidden.zeroWidth + hidden.bidi + hidden.tagChars,
  };
}
