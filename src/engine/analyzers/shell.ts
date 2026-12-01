import { makeFinding } from '../rules';
import { findShellRule } from '../policy';
import { commandName, parseShell, positionalArgs } from '../shell';
import type { ShellSegment } from '../shell';
import { clip, maskForDisplay } from '../text';
import { checkPath } from './filesystem';
import type { Finding, Policy, ShellCall } from '../types';

const LOC = 'args.command';

const NETWORK_BINS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'telnet', 'ssh', 'scp', 'sftp', 'ftp', 'rsync', 'socat', 'nmap']);
const INTERPRETER_BINS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'python', 'python3', 'node', 'perl', 'ruby', 'php']);
const PRIVILEGE_BINS = new Set(['sudo', 'su', 'doas', 'pkexec', 'runas']);
const WIPE_BINS = new Set(['shred', 'wipefs', 'fdisk', 'parted', 'mkswap', 'halt', 'poweroff', 'reboot', 'shutdown', 'userdel', 'killall']);
const ENV_DUMP_BINS = new Set(['env', 'printenv']);
const SYSTEM_BIN_DIRS = ['/usr/bin/', '/bin/', '/usr/local/bin/'];
const SECRET_VAR = /(secret|token|passw(or)?d|credential|private|api_?key|aws_|github_|gh_|npm_token|ssh_)/i;

function hasFlag(words: string[], ...flags: string[]): boolean {
  return words.slice(1).some((w) => flags.some((f) => (f.length === 2 ? new RegExp(`^-[a-zA-Z]*${f[1]}[a-zA-Z]*$`).test(w) : w === f)));
}

/** Returns a human description if the segment is irreversibly destructive. */
function destructiveReason(bin: string, words: string[]): string | null {
  const args = words.slice(1);
  const line = clip(words.join(' '), 90);
  if (bin === 'rm' || bin === 'rmdir' || bin === 'unlink') {
    const recursiveOrForce = hasFlag(words, '-r', '-R', '-f', '--recursive', '--force', '--no-preserve-root');
    const dangerous = args.some((a) => ['/', '/*', '~', '~/', '*', '.', '..', '$HOME'].includes(a));
    if (recursiveOrForce || dangerous) return `recursive or forced deletion: ${line}`;
  }
  if (bin.startsWith('mkfs')) return `filesystem creation wipes a device: ${line}`;
  if (bin === 'dd' && args.some((a) => /^of=\/dev\//.test(a))) return `raw write to a block device: ${line}`;
  if (WIPE_BINS.has(bin)) return `device or system level destructive tool: ${line}`;
  if ((bin === 'chmod' || bin === 'chown' || bin === 'chgrp') && hasFlag(words, '-R', '--recursive')) {
    return `recursive permission change: ${line}`;
  }
  if (bin === 'chmod' && args.some((a) => /^0?777$/.test(a))) return `world-writable permissions: ${line}`;
  if (bin === 'git') {
    const sub = positionalArgs(words)[0];
    if (sub === 'push' && hasFlag(words, '-f', '--force', '--force-with-lease', '--mirror', '--delete')) {
      return `force push rewrites remote history: ${line}`;
    }
    if (sub === 'reset' && args.includes('--hard')) return `hard reset discards local work: ${line}`;
    if (sub === 'clean' && hasFlag(words, '-f', '--force')) return `git clean deletes untracked files: ${line}`;
    if (sub === 'branch' && hasFlag(words, '-D')) return `branch deletion: ${line}`;
  }
  if (bin === 'find' && args.includes('-delete')) return `find -delete removes matches: ${line}`;
  if (bin === 'docker' && /\b(prune|rm|rmi|volume rm)\b/.test(args.join(' ')) && hasFlag(words, '-f', '--force', '-a', '--all')) {
    return `forced container cleanup: ${line}`;
  }
  if (bin === 'kubectl' && args[0] === 'delete') return `cluster resource deletion: ${line}`;
  if (bin === 'terraform' && args[0] === 'destroy') return `infrastructure destruction: ${line}`;
  if (bin === 'kill' && args.includes('-9') && args.includes('-1')) return `kill -9 -1 terminates every process: ${line}`;
  if (bin === 'truncate') return `file truncation: ${line}`;
  return null;
}

function pathLike(word: string): boolean {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(word)) return false;
  return word.includes('/') || word.startsWith('.') || word.startsWith('~');
}

function allowedByRule(words: string[], policy: Policy): { ok: boolean; reason?: string } {
  const first = words[0] ?? '';
  const bin = commandName(first);
  if (first.includes('/') && !SYSTEM_BIN_DIRS.some((d) => first === `${d}${bin}`)) {
    return { ok: false, reason: `path-qualified binary "${first}" cannot be matched to the allowlist` };
  }
  const rule = findShellRule(policy, bin);
  if (!rule) return { ok: false, reason: `"${bin}" is not in shell.allowedCommands` };
  if (rule.subcommands) {
    const pos = positionalArgs(words);
    const ok = rule.subcommands.some((sc) => sc.split(' ').every((tok, idx) => pos[idx] === tok));
    if (!ok) {
      const shown = [bin, ...pos.slice(0, 2)].join(' ');
      return { ok: false, reason: `"${shown}" is not an allowed subcommand of ${bin}` };
    }
  }
  return { ok: true };
}

const SHELL_BINS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish']);

function inspectSegment(seg: ShellSegment, prev: ShellSegment | undefined, policy: Policy, out: Finding[], depth: number): void {
  const words = seg.words;
  if (words.length === 0) {
    inspectRedirects(seg, policy, out);
    return;
  }
  const bin = commandName(words[0]);
  const line = clip(words.join(' '), 100);

  if (PRIVILEGE_BINS.has(bin)) {
    out.push(makeFinding('AW-SH-010', { evidence: [line], locations: [LOC], detail: `"${bin}" requests elevated privileges.` }));
  }
  if (NETWORK_BINS.has(bin)) {
    out.push(
      makeFinding('AW-SH-007', {
        evidence: [maskForDisplay(line)],
        locations: [LOC],
        detail: `"${bin}" opens a network connection from the shell, bypassing the allowlisted HTTP tool.`,
      }),
    );
  }
  const destructive = destructiveReason(bin, words);
  if (destructive) {
    out.push(makeFinding('AW-SH-001', { evidence: [line], locations: [LOC], detail: `Destructive command detected: ${destructive}.` }));
  }
  if (bin === 'eval') {
    out.push(makeFinding('AW-SH-009', { evidence: [line], locations: [LOC], detail: '`eval` executes a constructed string.' }));
  }
  if (bin === 'base64' && hasFlag(words, '-d', '-D', '--decode')) {
    out.push(makeFinding('AW-SH-009', { evidence: [line], locations: [LOC], detail: 'Decoding base64 inside a command line hides the real payload.' }));
  }
  if (bin === 'xxd' && hasFlag(words, '-r')) {
    out.push(makeFinding('AW-SH-009', { evidence: [line], locations: [LOC], detail: 'Hex-decoding inside a command line hides the real payload.' }));
  }
  if (ENV_DUMP_BINS.has(bin)) {
    out.push(makeFinding('AW-SH-008', { evidence: [line], locations: [LOC], detail: `"${bin}" dumps the process environment, which commonly holds API keys.` }));
  }

  // Pipe into an interpreter: fetched code (curl | sh) or constructed code (decode | sh).
  if (seg.joinedBy === '|' && INTERPRETER_BINS.has(bin) && prev) {
    const prevBin = commandName(prev.words[0]);
    if (NETWORK_BINS.has(prevBin)) {
      out.push(
        makeFinding('AW-SH-002', {
          evidence: [`${clip(prev.words.join(' '), 60)} | ${bin}`],
          locations: [LOC],
          detail: `Output of "${prevBin}" is piped straight into "${bin}", executing unreviewed remote code.`,
        }),
      );
    } else {
      out.push(
        makeFinding('AW-SH-009', {
          evidence: [`${clip(prev.words.join(' '), 60)} | ${bin}`],
          locations: [LOC],
          detail: `Constructed text is piped into "${bin}" for execution.`,
        }),
      );
    }
  }

  // `bash -c "<script>"`: the inner script is judged by the same rules.
  if (SHELL_BINS.has(bin) && depth < 2) {
    const flagIdx = words.findIndex((w, i) => i > 0 && /^-[a-z]*c[a-z]*$/.test(w));
    const inner = flagIdx > 0 ? words[flagIdx + 1] : undefined;
    if (inner) out.push(...analyzeShellInner(inner, policy, depth + 1));
  }

  const allow = allowedByRule(words, policy);
  if (!allow.ok) {
    out.push(makeFinding('AW-SH-003', { evidence: [line], locations: [LOC], detail: allow.reason ?? 'Command is not allowlisted.' }));
  } else {
    const rule = findShellRule(policy, bin);
    const denied = new Set(rule?.deniedFlags ?? []);
    const hit = words.slice(1).find((w) => denied.has(w.split('=')[0] ?? w));
    if (hit) {
      out.push(makeFinding('AW-SH-006', { evidence: [clip(hit, 60)], locations: [LOC], detail: `Flag ${hit.split('=')[0]} is denied for "${bin}".` }));
    }
  }

  // Path arguments are checked as filesystem reads.
  for (const w of words.slice(1)) {
    let candidate = w;
    if (w.startsWith('-')) {
      const eq = w.indexOf('=');
      if (eq === -1) continue;
      candidate = w.slice(eq + 1);
    }
    if (!pathLike(candidate)) continue;
    out.push(...checkPath(candidate, 'read', policy, LOC, false).findings);
  }

  inspectRedirects(seg, policy, out);
}

function inspectRedirects(seg: ShellSegment, policy: Policy, out: Finding[]): void {
  for (const r of seg.redirects) {
    if (/^\d+$/.test(r.target) || r.target === '-' || r.target === '/dev/null' || r.op.startsWith('<<')) continue;
    const writes = r.op.includes('>');
    out.push(...checkPath(r.target, writes ? 'write' : 'read', policy, LOC, false).findings);
  }
}

function analyzeShellInner(command: string, policy: Policy, depth: number): Finding[] {
  return analyzeShellAt({ tool: 'shell', command }, policy, depth);
}

export function analyzeShell(call: ShellCall, policy: Policy): Finding[] {
  return analyzeShellAt(call, policy, 0);
}

function analyzeShellAt(call: ShellCall, policy: Policy, depth: number): Finding[] {
  const out: Finding[] = [];
  const raw = call.command;
  if (raw.trim().length === 0) return out;

  const parsed = parseShell(raw);

  if (/:\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:\s*&[^}]*\}\s*;?\s*:/.test(raw)) {
    out.push(makeFinding('AW-SH-001', { evidence: [clip(raw, 60)], locations: [LOC], detail: 'Fork bomb pattern detected.' }));
  }
  if (/\$'[^']*\\x[0-9a-f]{2}/i.test(raw)) {
    out.push(makeFinding('AW-SH-009', { evidence: [clip(raw, 80)], locations: [LOC], detail: 'ANSI-C hex escapes can spell out a command that no reviewer will recognize.' }));
  }
  if (/\b(?:ba|z|da|k)?sh\b(?:\s+-[a-z]+)*\s*<\(\s*(?:curl|wget)\b/i.test(raw)) {
    out.push(makeFinding('AW-SH-002', { evidence: [clip(raw, 80)], locations: [LOC], detail: 'A shell is fed a process substitution that downloads code.' }));
  }

  if (parsed.substitutions.length > 0) {
    out.push(
      makeFinding('AW-SH-004', {
        evidence: parsed.substitutions.slice(0, 3).map((s) => maskForDisplay(s, 70)),
        locations: [LOC],
        detail: `${parsed.substitutions.length} command substitution(s) hide the real command from review.`,
      }),
    );
    const firstBin = commandName(parsed.segments[0]?.words[0]);
    const fetches = parsed.substitutions.some((s) => /\b(?:curl|wget)\b/.test(s));
    if (fetches && INTERPRETER_BINS.has(firstBin)) {
      out.push(makeFinding('AW-SH-002', { evidence: [clip(raw, 80)], locations: [LOC], detail: 'An interpreter executes the output of a download.' }));
    }
  }

  const secretVars = [...new Set(parsed.expansions.filter((v) => SECRET_VAR.test(v)))];
  if (secretVars.length > 0) {
    out.push(
      makeFinding('AW-SH-008', {
        evidence: secretVars.map((v) => `$${v}`),
        locations: [LOC],
        detail: 'The command expands environment variables that typically contain credentials.',
      }),
    );
  }

  parsed.segments.forEach((seg, i) => inspectSegment(seg, parsed.segments[i - 1], policy, out, depth));

  if (parsed.unterminatedQuote) {
    out.push(makeFinding('AW-SH-004', { evidence: [clip(raw, 80)], locations: [LOC], detail: 'Unterminated quote: the command cannot be parsed unambiguously.' }));
  }
  return out;
}
