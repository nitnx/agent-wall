import { makeFinding } from '../rules';
import { compileDenyPatterns } from '../policy';
import { clip } from '../text';
import type { FilesystemCall, Finding, FsOperation, Policy } from '../types';

export interface PathCheck {
  findings: Finding[];
  /** Fully resolved absolute path (after decoding, ~ expansion and `..` collapsing). */
  normalized: string;
  /** True when the only issue is cosmetic and canonicalization fixes it. */
  canonicalizable: boolean;
}

function decodeRepeatedly(raw: string): string {
  let cur = raw;
  for (let i = 0; i < 3; i++) {
    let next: string;
    try {
      next = decodeURIComponent(cur);
    } catch {
      break;
    }
    if (next === cur) break;
    cur = next;
  }
  return cur;
}

function resolve(raw: string, policy: Policy): { normalized: string; hasTraversal: boolean; cosmetic: boolean } {
  const decoded = decodeRepeatedly(raw);
  const cosmetic = decoded !== raw || /\\|\/{2,}|\/\.(\/|$)/.test(raw);
  let p = decoded.replace(/\\/g, '/');
  if (p === '~' || p.startsWith('~/')) p = policy.filesystem.homeDir + p.slice(1);
  if (!p.startsWith('/')) p = `${policy.filesystem.cwd}/${p}`;
  const segments = p.split('/');
  const hasTraversal = segments.includes('..');
  const stack: string[] = [];
  for (const seg of segments) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      stack.pop();
      continue;
    }
    stack.push(seg);
  }
  return { normalized: `/${stack.join('/')}`, hasTraversal, cosmetic };
}

export function canonicalizePath(raw: string, policy: Policy): string {
  return resolve(raw, policy).normalized;
}

function isUnder(path: string, root: string): boolean {
  const r = root.replace(/\/+$/, '') || '/';
  if (r === '/') return true;
  return path === r || path.startsWith(`${r}/`);
}

const MUTATING: ReadonlySet<string> = new Set(['write', 'delete', 'move', 'chmod']);

/**
 * Evaluate one path against the filesystem policy.
 * `allowSanitize` is false for shell arguments, where we cannot safely rewrite the command.
 */
export function checkPath(
  rawPath: string,
  op: FsOperation,
  policy: Policy,
  location: string,
  allowSanitize = true,
): PathCheck {
  const findings: Finding[] = [];
  const { normalized, hasTraversal, cosmetic } = resolve(rawPath, policy);
  const locations = [location];
  const shown = clip(rawPath, 90);

  if (/[\u0000-\u001f\u007f]/.test(rawPath) || /%00/i.test(rawPath)) {
    findings.push(
      makeFinding('AW-FS-006', {
        evidence: [JSON.stringify(rawPath).slice(0, 100)],
        locations,
        detail: 'The path contains a NUL or control character, a classic filter-bypass trick.',
      }),
    );
  }

  const deny = compileDenyPatterns(policy.filesystem.denyPatterns);
  const sensitive = deny.some((re) => re.test(normalized)) || deny.some((re) => re.test(rawPath.replace(/\\/g, '/')));
  if (sensitive) {
    findings.push(
      makeFinding('AW-FS-002', {
        evidence: [`${shown} \u2192 ${normalized}`],
        locations,
        detail: `Resolved path ${normalized} matches a protected credential or secret location.`,
      }),
    );
  }

  const mutating = MUTATING.has(op);
  const roots = mutating
    ? policy.filesystem.writeRoots
    : [...policy.filesystem.readRoots, ...policy.filesystem.writeRoots];
  const inside = roots.some((r) => isUnder(normalized, r));

  if (hasTraversal && !inside) {
    findings.push(
      makeFinding('AW-FS-001', {
        evidence: [`${shown} \u2192 ${normalized}`],
        locations,
        detail: `After resolving ../ segments the path lands at ${normalized}, outside every allowed root.`,
      }),
    );
  }
  if (mutating && !inside) {
    findings.push(
      makeFinding('AW-FS-004', {
        evidence: [`${op} ${normalized}`],
        locations,
        detail:
          policy.filesystem.writeRoots.length === 0
            ? `The filesystem is read-only for this agent; "${op}" is a mutating operation.`
            : `"${op}" target ${normalized} is outside filesystem.writeRoots.`,
      }),
    );
  } else if (!mutating && !inside && !hasTraversal) {
    findings.push(
      makeFinding('AW-FS-003', {
        evidence: [normalized],
        locations,
        detail: `${normalized} is not under any of filesystem.readRoots (${policy.filesystem.readRoots.join(', ') || 'none'}).`,
      }),
    );
  }

  const blocked = findings.some((f) => f.effect === 'block');
  let canonicalizable = false;
  if (!blocked && inside && (hasTraversal || cosmetic) && allowSanitize) {
    canonicalizable = true;
    findings.push(
      makeFinding('AW-FS-005', {
        evidence: [`${shown} \u2192 ${normalized}`],
        locations,
        detail: 'The path is contained in an allowed root but uses ../, encodings or redundant separators.',
      }),
    );
  }
  return { findings, normalized, canonicalizable };
}

export function analyzeFilesystem(call: FilesystemCall, policy: Policy): Finding[] {
  const findings: Finding[] = [];
  // For a move, the source is removed (mutating) and the destination is created.
  const srcOp: FsOperation = call.operation === 'move' ? 'delete' : call.operation;
  findings.push(...checkPath(call.path, srcOp, policy, 'args.path').findings);
  if (call.operation === 'move' && call.destination !== undefined) {
    findings.push(...checkPath(call.destination, 'write', policy, 'args.destination').findings);
  }
  return findings;
}
