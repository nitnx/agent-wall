/**
 * A deliberately small POSIX-ish shell lexer. It does not execute anything; it only
 * answers the questions a firewall cares about: what binaries run, with which arguments,
 * where does output go, and is anything hiding behind a substitution?
 */

export interface Redirect {
  op: string;
  target: string;
}

export interface ShellSegment {
  /** Operator that joined this segment to the previous one (`&&`, `|`, `;` ...). */
  joinedBy: string | null;
  /** Leading VAR=value assignments are split off from the command words. */
  assignments: string[];
  words: string[];
  redirects: Redirect[];
}

export interface ShellParse {
  segments: ShellSegment[];
  /** Raw text of `$(...)`, backticks and process substitutions that are live (not single-quoted). */
  substitutions: string[];
  /** Variable names expanded outside single quotes, e.g. `AWS_SECRET_ACCESS_KEY`. */
  expansions: string[];
  unterminatedQuote: boolean;
}

const OPERATORS = ['&&', '||', ';;', ';', '|', '&', '\n'];
const REDIRECT_OPS = ['&>>', '&>', '2>>', '2>&1', '2>', '>>', '>&', '>|', '>', '<<<', '<<', '<'];

export function parseShell(command: string): ShellParse {
  const segments: ShellSegment[] = [];
  const substitutions: string[] = [];
  const expansions: string[] = [];
  let unterminatedQuote = false;

  let words: string[] = [];
  let redirects: Redirect[] = [];
  let joinedBy: string | null = null;
  let current = '';
  let hasToken = false;
  let pendingRedirect: string | null = null;

  const pushWord = () => {
    if (!hasToken) return;
    if (pendingRedirect !== null) {
      redirects.push({ op: pendingRedirect, target: current });
      pendingRedirect = null;
    } else {
      words.push(current);
    }
    current = '';
    hasToken = false;
  };

  const pushSegment = (nextJoin: string | null) => {
    pushWord();
    if (words.length > 0 || redirects.length > 0) {
      const assignments: string[] = [];
      while (words.length > 0 && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0] ?? '')) {
        assignments.push(words.shift() as string);
      }
      segments.push({ joinedBy, assignments, words, redirects });
    }
    words = [];
    redirects = [];
    joinedBy = nextJoin;
  };

  const readBalanced = (start: number, open: string, close: string): number => {
    let depth = 0;
    for (let j = start; j < command.length; j++) {
      const ch = command[j];
      if (ch === open) depth++;
      else if (ch === close) {
        depth--;
        if (depth === 0) return j;
      }
    }
    return command.length - 1;
  };

  let i = 0;
  while (i < command.length) {
    const ch = command[i] as string;

    // Single quotes: fully literal.
    if (ch === "'") {
      const end = command.indexOf("'", i + 1);
      hasToken = true;
      if (end === -1) {
        unterminatedQuote = true;
        current += command.slice(i + 1);
        i = command.length;
      } else {
        current += command.slice(i + 1, end);
        i = end + 1;
      }
      continue;
    }

    // Double quotes: literal except for escapes, $(...), backticks and $VAR.
    if (ch === '"') {
      hasToken = true;
      i++;
      let closed = false;
      while (i < command.length) {
        const c = command[i] as string;
        if (c === '\\' && i + 1 < command.length) {
          current += command[i + 1];
          i += 2;
          continue;
        }
        if (c === '"') {
          closed = true;
          i++;
          break;
        }
        if (c === '$' && command[i + 1] === '(') {
          const end = readBalanced(i + 1, '(', ')');
          substitutions.push(command.slice(i, end + 1));
          current += command.slice(i, end + 1);
          i = end + 1;
          continue;
        }
        if (c === '`') {
          const end = command.indexOf('`', i + 1);
          const stop = end === -1 ? command.length - 1 : end;
          substitutions.push(command.slice(i, stop + 1));
          current += command.slice(i, stop + 1);
          i = stop + 1;
          continue;
        }
        if (c === '$') {
          const m = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)/.exec(command.slice(i));
          if (m?.[1]) expansions.push(m[1]);
        }
        current += c;
        i++;
      }
      if (!closed) unterminatedQuote = true;
      continue;
    }

    if (ch === '\\' && i + 1 < command.length) {
      hasToken = true;
      current += command[i + 1];
      i += 2;
      continue;
    }

    // Substitutions outside quotes.
    if (ch === '$' && command[i + 1] === '(') {
      const end = readBalanced(i + 1, '(', ')');
      substitutions.push(command.slice(i, end + 1));
      hasToken = true;
      current += command.slice(i, end + 1);
      i = end + 1;
      continue;
    }
    if ((ch === '<' || ch === '>') && command[i + 1] === '(') {
      const end = readBalanced(i + 1, '(', ')');
      substitutions.push(command.slice(i, end + 1));
      hasToken = true;
      current += command.slice(i, end + 1);
      i = end + 1;
      continue;
    }
    if (ch === '`') {
      const end = command.indexOf('`', i + 1);
      const stop = end === -1 ? command.length - 1 : end;
      substitutions.push(command.slice(i, stop + 1));
      hasToken = true;
      current += command.slice(i, stop + 1);
      i = stop + 1;
      continue;
    }
    if (ch === '$') {
      const m = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)/.exec(command.slice(i));
      if (m?.[1]) expansions.push(m[1]);
      hasToken = true;
      current += ch;
      i++;
      continue;
    }

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\r') {
      pushWord();
      i++;
      continue;
    }

    // Redirects (check before control operators because `&>` starts with `&`).
    const redirect = REDIRECT_OPS.find((op) => command.startsWith(op, i));
    if (redirect && !(redirect === '<' && command[i + 1] === '(')) {
      // A bare digit immediately before the redirect belongs to it (e.g. `2>`), already covered.
      pushWord();
      if (redirect === '2>&1') {
        i += redirect.length;
        continue;
      }
      pendingRedirect = redirect;
      i += redirect.length;
      continue;
    }

    // Control operators
    const op = OPERATORS.find((o) => command.startsWith(o, i));
    if (op) {
      pushSegment(op === '\n' ? ';' : op);
      i += op.length;
      continue;
    }

    hasToken = true;
    current += ch;
    i++;
  }
  pushSegment(null);

  return { segments, substitutions, expansions, unterminatedQuote };
}

/** Basename of the command word, e.g. `/usr/bin/git` -> `git`. */
export function commandName(word: string | undefined): string {
  if (!word) return '';
  const idx = word.lastIndexOf('/');
  return idx === -1 ? word : word.slice(idx + 1);
}

/** Non-flag words after the binary, used to match `npm run lint` style subcommands. */
export function positionalArgs(words: string[]): string[] {
  return words.slice(1).filter((w) => !w.startsWith('-'));
}
