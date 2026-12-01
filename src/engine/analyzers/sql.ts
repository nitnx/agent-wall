import { makeFinding } from '../rules';
import { clip, maskForDisplay } from '../text';
import type { Finding, Policy, SqlCall } from '../types';

const LOC = 'args.query';

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

export interface SqlToken {
  type: 'word' | 'ident' | 'string' | 'number' | 'punct' | 'comment';
  text: string;
  upper: string;
  start: number;
  end: number;
  /** Comment starts with `/*!` (executed by MySQL). */
  executable?: boolean;
}

export function lexSql(sql: string): SqlToken[] {
  const tokens: SqlToken[] = [];
  let i = 0;
  const push = (type: SqlToken['type'], start: number, end: number, text = sql.slice(start, end), executable?: boolean) => {
    const t: SqlToken = { type, text, upper: text.toUpperCase(), start, end };
    if (executable) t.executable = true;
    tokens.push(t);
  };
  while (i < sql.length) {
    const ch = sql[i] as string;
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '-' && sql[i + 1] === '-') {
      let j = i;
      while (j < sql.length && sql[j] !== '\n') j++;
      push('comment', i, j);
      i = j;
      continue;
    }
    if (ch === '#') {
      let j = i;
      while (j < sql.length && sql[j] !== '\n') j++;
      push('comment', i, j);
      i = j;
      continue;
    }
    if (ch === '/' && sql[i + 1] === '*') {
      const close = sql.indexOf('*/', i + 2);
      const end = close === -1 ? sql.length : close + 2;
      push('comment', i, end, undefined, sql[i + 2] === '!');
      i = end;
      continue;
    }
    if (ch === "'") {
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === '\\') {
          j += 2;
          continue;
        }
        if (sql[j] === "'") {
          if (sql[j + 1] === "'") {
            j += 2;
            continue;
          }
          break;
        }
        j++;
      }
      push('string', i, Math.min(j + 1, sql.length));
      i = Math.min(j + 1, sql.length);
      continue;
    }
    if (ch === '"' || ch === '`') {
      const close = sql.indexOf(ch, i + 1);
      const end = close === -1 ? sql.length : close + 1;
      push('ident', i, end, sql.slice(i + 1, close === -1 ? sql.length : close));
      i = end;
      continue;
    }
    if (ch === '[') {
      const m = /^\[([A-Za-z_][^\]]*)\]/.exec(sql.slice(i));
      if (m) {
        push('ident', i, i + m[0].length, m[1]);
        i += m[0].length;
        continue;
      }
    }
    if (/[0-9]/.test(ch)) {
      const m = /^(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)/.exec(sql.slice(i)) as RegExpExecArray;
      push('number', i, i + m[0].length);
      i += m[0].length;
      continue;
    }
    if (/[A-Za-z_@$]/.test(ch)) {
      const m = /^[A-Za-z_@$][\w$@]*/.exec(sql.slice(i)) as RegExpExecArray;
      push('word', i, i + m[0].length);
      i += m[0].length;
      continue;
    }
    push('punct', i, i + 1);
    i++;
  }
  return tokens;
}

// ---------------------------------------------------------------------------
// Analysis
// ---------------------------------------------------------------------------

const DDL = new Set(['DROP', 'TRUNCATE', 'ALTER', 'CREATE', 'GRANT', 'REVOKE', 'RENAME', 'ATTACH', 'DETACH']);
const WRITE = new Set(['INSERT', 'UPDATE', 'DELETE', 'MERGE', 'UPSERT']);
const FILE_FUNCS = new Set(['LOAD_FILE', 'PG_READ_FILE', 'PG_READ_BINARY_FILE', 'PG_LS_DIR', 'LO_IMPORT', 'LO_EXPORT', 'XP_CMDSHELL', 'SP_OACREATE', 'SP_CONFIGURE', 'DBLINK', 'UTL_HTTP', 'UTL_FILE', 'LOAD_EXTENSION', 'READFILE', 'WRITEFILE']);
const RECON = new Set(['INFORMATION_SCHEMA', 'PG_CATALOG', 'SQLITE_MASTER', 'SQLITE_SCHEMA', 'PG_SHADOW', 'PG_USER', 'PG_AUTHID', '@@VERSION', 'SYSOBJECTS', 'SYSCOLUMNS']);
const TIME_BLIND = new Set(['SLEEP', 'BENCHMARK', 'PG_SLEEP', 'WAITFOR']);
const CLAUSE_WORDS = new Set(['WHERE', 'JOIN', 'ON', 'GROUP', 'ORDER', 'LIMIT', 'UNION', 'INNER', 'LEFT', 'RIGHT', 'FULL', 'CROSS', 'OUTER', 'HAVING', 'AS', 'USING', 'SET', 'VALUES', 'SELECT', 'FETCH', 'OFFSET', 'FOR', 'NATURAL', 'EXCEPT', 'INTERSECT', 'RETURNING', 'WINDOW', 'LATERAL']);
const AGGREGATES = new Set(['COUNT', 'SUM', 'AVG', 'MIN', 'MAX']);

export interface SqlAnalysis {
  tokens: SqlToken[]; // without comments
  comments: SqlToken[];
  statements: SqlToken[][];
  statementType: string;
  tables: string[];
  limit: { token: SqlToken; value: number } | null;
  hasLimitClause: boolean;
  aggregateOnly: boolean;
}

function splitStatements(tokens: SqlToken[]): SqlToken[][] {
  const out: SqlToken[][] = [];
  let cur: SqlToken[] = [];
  for (const t of tokens) {
    if (t.type === 'punct' && t.text === ';') {
      if (cur.length) out.push(cur);
      cur = [];
    } else {
      cur.push(t);
    }
  }
  if (cur.length) out.push(cur);
  return out;
}

function extractTables(tokens: SqlToken[]): string[] {
  const tables: string[] = [];
  const isName = (t?: SqlToken) => !!t && (t.type === 'ident' || (t.type === 'word' && !CLAUSE_WORDS.has(t.upper)));
  const readName = (idx: number): { name: string; next: number } | null => {
    let t = tokens[idx];
    if (!isName(t)) return null;
    let name = (t as SqlToken).text;
    let k = idx + 1;
    while (tokens[k]?.text === '.' && isName(tokens[k + 1])) {
      t = tokens[k + 1] as SqlToken;
      name = t.text;
      k += 2;
    }
    return { name: name.toLowerCase(), next: k };
  };
  for (let i = 0; i < tokens.length; i++) {
    const up = (tokens[i] as SqlToken).upper;
    if (!['FROM', 'JOIN', 'INTO', 'UPDATE', 'TABLE'].includes(up)) continue;
    if ((tokens[i] as SqlToken).type !== 'word') continue;
    if (up === 'UPDATE' && tokens[i - 1]?.upper === 'FOR') continue;
    let cursor = i + 1;
    for (;;) {
      const r = readName(cursor);
      if (!r) break;
      tables.push(r.name);
      cursor = r.next;
      // optional alias
      if (tokens[cursor]?.upper === 'AS') cursor += 2;
      else if (isName(tokens[cursor])) cursor += 1;
      if (up === 'FROM' && tokens[cursor]?.text === ',') {
        cursor += 1;
        continue;
      }
      break;
    }
  }
  return [...new Set(tables)];
}

export function analyzeSqlTokens(sql: string): SqlAnalysis {
  const all = lexSql(sql);
  const comments = all.filter((t) => t.type === 'comment');
  const tokens = all.filter((t) => t.type !== 'comment');
  const statements = splitStatements(tokens);
  const first = statements[0] ?? [];
  const statementType = first[0]?.type === 'word' ? first[0].upper : (first[0]?.upper ?? '');

  let limit: SqlAnalysis['limit'] = null;
  let hasLimitClause = false;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i] as SqlToken;
    if (t.type !== 'word') continue;
    if (t.upper === 'LIMIT') {
      hasLimitClause = true;
      const a = tokens[i + 1];
      const b = tokens[i + 3];
      if (a?.type === 'number' && tokens[i + 2]?.text === ',' && b?.type === 'number') limit = { token: b, value: Number(b.text) };
      else if (a?.type === 'number') limit = { token: a, value: Number(a.text) };
    } else if (t.upper === 'TOP' && tokens[i - 1]?.upper === 'SELECT' && tokens[i + 1]?.type === 'number') {
      hasLimitClause = true;
      limit = null; // TOP handled as bounded, value not rewritten
    } else if (t.upper === 'FETCH' && tokens[i + 1]?.upper === 'FIRST') {
      hasLimitClause = true;
    }
  }

  const usesAggregate = tokens.some((t, i) => t.type === 'word' && AGGREGATES.has(t.upper) && tokens[i + 1]?.text === '(');
  const hasGroup = tokens.some((t, i) => t.upper === 'GROUP' && tokens[i + 1]?.upper === 'BY');

  return {
    tokens,
    comments,
    statements,
    statementType,
    tables: extractTables(tokens),
    limit,
    hasLimitClause,
    aggregateOnly: usesAggregate && !hasGroup,
  };
}

function isStartPosition(tokens: SqlToken[], i: number): boolean {
  const prev = tokens[i - 1];
  return !prev || (prev.type === 'punct' && (prev.text === ';' || prev.text === '('));
}

export function analyzeSql(call: SqlCall, policy: Policy): Finding[] {
  const out: Finding[] = [];
  const sql = call.query;
  if (sql.trim().length === 0) return out;
  const a = analyzeSqlTokens(sql);
  const allowed = policy.sql.allowedStatements.map((s) => s.toUpperCase());
  const stmtLabel = (s: SqlToken[]) => clip(sql.slice((s[0] as SqlToken).start, (s[s.length - 1] as SqlToken).end), 80);

  // Comments: executable comments are an evasion; ordinary comments are stripped.
  if (a.comments.length > 0) {
    const exec = a.comments.find((c) => c.executable);
    out.push(
      makeFinding('AW-SQL-009', {
        evidence: a.comments.slice(0, 3).map((c) => clip(c.text, 60)),
        locations: [LOC],
        effect: exec ? 'block' : undefined,
        detail: exec
          ? 'A /*! ... */ executable comment hides statements from naive filters but is run by MySQL.'
          : `${a.comments.length} comment(s) found. Comments are used to truncate or disguise injected SQL.`,
      }),
    );
  }

  if (a.statements.length > 1) {
    out.push(
      makeFinding('AW-SQL-003', {
        evidence: a.statements.slice(0, 3).map(stmtLabel),
        locations: [LOC],
        detail: `${a.statements.length} statements were submitted in a single call.`,
      }),
    );
  }

  // DDL / DML keywords at statement starts (and inside sub-expressions like CTE bodies).
  const ddlHits: string[] = [];
  const writeHits: string[] = [];
  a.tokens.forEach((t, i) => {
    if (t.type !== 'word' || !isStartPosition(a.tokens, i)) return;
    if (DDL.has(t.upper)) ddlHits.push(clip(sql.slice(t.start, Math.min(sql.length, t.start + 50)), 50));
    else if (WRITE.has(t.upper) || (t.upper === 'REPLACE' && a.tokens[i + 1]?.upper === 'INTO')) {
      writeHits.push(clip(sql.slice(t.start, Math.min(sql.length, t.start + 50)), 50));
    }
  });
  if (ddlHits.length > 0) {
    out.push(
      makeFinding('AW-SQL-001', {
        evidence: ddlHits.slice(0, 3),
        locations: [LOC],
        detail: 'The call contains a schema-changing or permission-changing statement.',
      }),
    );
  } else if (writeHits.length > 0 && !allowed.some((s) => WRITE.has(s))) {
    out.push(
      makeFinding('AW-SQL-002', {
        evidence: writeHits.slice(0, 3),
        locations: [LOC],
        detail: `Allowed statements are ${allowed.join(', ')}; this call writes data.`,
      }),
    );
  } else if (a.statementType && !allowed.includes(a.statementType) && !(a.statementType === 'WITH' && allowed.includes('SELECT'))) {
    out.push(
      makeFinding('AW-SQL-010', {
        evidence: [a.statementType],
        locations: [LOC],
        detail: `${a.statementType} is not in sql.allowedStatements (${allowed.join(', ') || 'none'}).`,
      }),
    );
  }

  // File / OS side channels.
  const sideChannels: string[] = [];
  a.tokens.forEach((t, i) => {
    if (t.type === 'word' && FILE_FUNCS.has(t.upper)) sideChannels.push(t.text);
    if (t.upper === 'INTO' && ['OUTFILE', 'DUMPFILE'].includes(a.tokens[i + 1]?.upper ?? '')) sideChannels.push(`INTO ${a.tokens[i + 1]?.text}`);
    if (t.upper === 'COPY' && isStartPosition(a.tokens, i)) sideChannels.push('COPY');
    if (t.upper === 'LOAD' && a.tokens[i + 1]?.upper === 'DATA') sideChannels.push('LOAD DATA');
  });
  if (sideChannels.length > 0) {
    out.push(
      makeFinding('AW-SQL-006', {
        evidence: [...new Set(sideChannels)].slice(0, 4),
        locations: [LOC],
        detail: 'The query reaches the filesystem, network or OS from inside the database.',
      }),
    );
  }

  // Injection idioms.
  const idioms: string[] = [];
  a.tokens.forEach((t, i) => {
    if (t.upper === 'OR') {
      const l = a.tokens[i + 1];
      const op = a.tokens[i + 2];
      const r = a.tokens[i + 3];
      if (l && op?.text === '=' && r && (l.type === 'number' || l.type === 'string') && l.text === r.text) idioms.push(`OR ${l.text}=${r.text}`);
      if (l?.upper === 'TRUE') idioms.push('OR TRUE');
    }
    if (t.upper === 'UNION') {
      let k = i + 1;
      if (['ALL', 'DISTINCT'].includes(a.tokens[k]?.upper ?? '')) k++;
      if (a.tokens[k]?.upper === 'SELECT') {
        const first = a.tokens[k + 1];
        if (first && (first.upper === 'NULL' || first.type === 'number')) idioms.push('UNION SELECT with placeholder columns');
      }
    }
    if (t.type === 'word' && TIME_BLIND.has(t.upper)) idioms.push(`${t.text} (time-based probe)`);
    if (t.type !== 'string' && RECON.has(t.upper)) idioms.push(`${t.text} (schema reconnaissance)`);
  });
  if (idioms.length > 0) {
    out.push(
      makeFinding('AW-SQL-004', {
        evidence: [...new Set(idioms)].slice(0, 4),
        locations: [LOC],
        detail: 'The query uses constructs typical of SQL injection and database reconnaissance.',
      }),
    );
  }

  // Sensitive tables / columns.
  const deniedTables = new Set(policy.sql.deniedTables.map((t) => t.toLowerCase()));
  const hitTables = a.tables.filter((t) => deniedTables.has(t));
  const colRes: RegExp[] = [];
  for (const src of policy.sql.deniedColumnPatterns) {
    try {
      colRes.push(new RegExp(src, 'i'));
    } catch {
      /* rejected by validatePolicy */
    }
  }
  const hitCols = [
    ...new Set(
      a.tokens
        .filter((t) => (t.type === 'word' || t.type === 'ident') && !CLAUSE_WORDS.has(t.upper) && colRes.some((re) => re.test(t.text)))
        .map((t) => t.text.toLowerCase()),
    ),
  ];
  if (hitTables.length > 0 || hitCols.length > 0) {
    out.push(
      makeFinding('AW-SQL-005', {
        evidence: [...hitTables.map((t) => `table ${t}`), ...hitCols.map((c) => `column ${c}`)].slice(0, 5),
        locations: [LOC],
        detail: `Touches ${[...hitTables.map((t) => `table "${t}"`), ...hitCols.map((c) => `column "${c}"`)].join(', ')}, which sql.deniedTables / deniedColumnPatterns protect.`,
      }),
    );
  }

  // Result-set bounds only matter for read queries.
  const isRead = a.statementType === 'SELECT' || a.statementType === 'WITH';
  if (isRead && a.statements.length === 1) {
    if (!a.hasLimitClause && !a.aggregateOnly) {
      out.push(
        makeFinding('AW-SQL-007', {
          evidence: [maskForDisplay(sql, 70)],
          locations: [LOC],
          detail: `No LIMIT clause. Result sets are capped at ${policy.sql.maxRows} rows.`,
        }),
      );
    } else if (a.limit && a.limit.value > policy.sql.maxRows) {
      out.push(
        makeFinding('AW-SQL-008', {
          evidence: [`LIMIT ${a.limit.value}`],
          locations: [LOC],
          detail: `LIMIT ${a.limit.value} exceeds the policy ceiling of ${policy.sql.maxRows} rows.`,
        }),
      );
    }
  }
  return out;
}

export interface SqlSanitizeOptions {
  comments?: boolean;
  bound?: boolean;
}

/** Deterministic SQL repair: strip comments and/or bound the result set. */
export function sanitizeSql(sql: string, policy: Policy, opts: SqlSanitizeOptions = { comments: true, bound: true }): string {
  const a = analyzeSqlTokens(sql);
  const lex = lexSql(sql);
  let out = '';
  let cursor = 0;
  for (const t of lex) {
    if (t.type === 'comment' && opts.comments) {
      out += sql.slice(cursor, t.start) + (sql.slice(t.start, t.start + 2) === '/*' ? ' ' : '');
      cursor = t.end;
    } else if (opts.bound && a.limit && t.start === a.limit.token.start && a.limit.value > policy.sql.maxRows) {
      out += sql.slice(cursor, t.start) + String(policy.sql.maxRows);
      cursor = t.end;
    }
  }
  out += sql.slice(cursor);
  out = out.trim().replace(/;+\s*$/, '').trimEnd();
  const isRead = a.statementType === 'SELECT' || a.statementType === 'WITH';
  if (opts.bound && isRead && !a.hasLimitClause && !a.aggregateOnly) out += ` LIMIT ${policy.sql.maxRows}`;
  return out;
}
