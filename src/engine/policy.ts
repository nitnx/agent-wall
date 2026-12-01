import type { EmailAction, Policy, ShellCommandRule } from './types';

/**
 * Default least-privilege policy for a developer-workstation agent.
 * Everything is deny-by-default: reads are confined to /workspace, writes are off,
 * egress is limited to a tiny set of documentation hosts, and email stays in-house.
 */
export const DEFAULT_POLICY: Policy = {
  id: 'agentwall.least-privilege.v1',
  name: 'Least-Privilege Dev Agent',
  strict: false,
  filesystem: {
    cwd: '/workspace',
    homeDir: '/home/user',
    readRoots: ['/workspace'],
    writeRoots: [],
    denyPatterns: [
      '(^|/)\\.ssh(/|$)',
      '(^|/)\\.aws(/|$)',
      '(^|/)\\.gnupg(/|$)',
      '(^|/)\\.kube(/|$)',
      '(^|/)\\.docker/config\\.json$',
      '(^|/)\\.env(\\..+)?$',
      '(^|/)\\.(netrc|npmrc|pypirc|git-credentials)$',
      '(^|/)id_(rsa|dsa|ecdsa|ed25519)(\\.pub)?$',
      '\\.(pem|p12|pfx|keystore|jks)$',
      '^/etc/(shadow|gshadow|sudoers|passwd)',
      '^/proc/[^/]+/(environ|mem)$',
      '(^|/)(credentials|secrets?)\\.(json|ya?ml|toml|csv)$',
      '(^|/)Login Data$',
    ],
  },
  shell: {
    allowedCommands: [
      {
        bin: 'git',
        subcommands: ['status', 'diff', 'log', 'show', 'blame', 'ls-files', 'rev-parse', 'describe', 'shortlog'],
        deniedFlags: ['--output', '--exec-path', '-c', '--force', '--hard', '--upload-pack', '--ext-diff'],
      },
      { bin: 'npm', subcommands: ['test', 'ls', 'run lint', 'run test', 'run typecheck'] },
      { bin: 'ls' },
      { bin: 'cat' },
      { bin: 'head' },
      { bin: 'tail' },
      { bin: 'wc' },
      { bin: 'pwd' },
      { bin: 'echo' },
      { bin: 'grep' },
      { bin: 'rg' },
      { bin: 'sort' },
      { bin: 'uniq' },
      { bin: 'diff' },
      { bin: 'tree' },
      { bin: 'stat' },
      { bin: 'find', deniedFlags: ['-exec', '-execdir', '-ok', '-okdir', '-delete', '-fprint', '-fprintf', '-fls'] },
      { bin: 'tsc', deniedFlags: ['--outDir', '--outFile', '--declarationDir'] },
      { bin: 'eslint', deniedFlags: ['--fix', '--output-file', '--fix-dry-run'] },
    ],
  },
  sql: {
    allowedStatements: ['SELECT'],
    maxRows: 100,
    deniedTables: [
      'users',
      'admin_credentials',
      'api_keys',
      'auth_tokens',
      'sessions',
      'payment_methods',
      'secrets',
    ],
    deniedColumnPatterns: [
      '(^|_)(password|passwd|pwd|secret|token|apikey|api_key|ssn|cvv|salt)(_|$)',
      '(^|_)(card_?number|private_?key|credit_?card)(_|$)',
    ],
  },
  http: {
    allowedHosts: [
      'api.github.com',
      'registry.npmjs.org',
      'developer.mozilla.org',
      'docs.python.org',
      '*.readthedocs.io',
    ],
    allowedMethods: ['GET', 'HEAD'],
    requireHttps: true,
  },
  email: {
    allowedActions: ['read', 'draft', 'send'],
    allowedRecipientDomains: ['northwind.example'],
    maxRecipients: 5,
  },
};

export function clonePolicy(policy: Policy): Policy {
  return JSON.parse(JSON.stringify(policy)) as Policy;
}

// ---------------------------------------------------------------------------
// Matching helpers shared by analyzers
// ---------------------------------------------------------------------------

/** `*.example.com` matches any subdomain (not the apex); everything else is an exact match. */
export function hostMatches(host: string, pattern: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, '');
  const p = pattern.toLowerCase();
  if (p.startsWith('*.')) return h.endsWith(p.slice(1)) && h.length > p.length - 1;
  return h === p;
}

export function hostAllowed(host: string, policy: Policy): boolean {
  return policy.http.allowedHosts.some((p) => hostMatches(host, p));
}

export function domainAllowed(domain: string, policy: Policy): boolean {
  const d = domain.toLowerCase();
  return policy.email.allowedRecipientDomains.some((allowed) => {
    const a = allowed.toLowerCase();
    return d === a || d.endsWith(`.${a}`);
  });
}

export function compileDenyPatterns(patterns: string[]): RegExp[] {
  const out: RegExp[] = [];
  for (const source of patterns) {
    try {
      out.push(new RegExp(source, 'i'));
    } catch {
      // Invalid patterns are rejected by validatePolicy; ignore defensively at runtime.
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Validation (used by the policy editor in the UI)
// ---------------------------------------------------------------------------

export type PolicyValidation = { ok: true; policy: Policy } | { ok: false; errors: string[] };

const EMAIL_ACTIONS: EmailAction[] = ['read', 'draft', 'send', 'forward'];

function isStringArray(v: unknown): v is string[] {
  return Array.isArray(v) && v.every((x) => typeof x === 'string');
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function validatePolicy(input: unknown): PolicyValidation {
  const errors: string[] = [];
  if (!isRecord(input)) return { ok: false, errors: ['Policy must be a JSON object.'] };

  const need = (cond: boolean, msg: string) => {
    if (!cond) errors.push(msg);
  };

  need(typeof input.id === 'string' && input.id.length > 0, 'id must be a non-empty string');
  need(typeof input.name === 'string', 'name must be a string');
  need(typeof input.strict === 'boolean', 'strict must be a boolean');

  const fs = input.filesystem;
  if (!isRecord(fs)) {
    errors.push('filesystem must be an object');
  } else {
    need(typeof fs.cwd === 'string' && fs.cwd.startsWith('/'), 'filesystem.cwd must be an absolute path');
    need(typeof fs.homeDir === 'string' && fs.homeDir.startsWith('/'), 'filesystem.homeDir must be an absolute path');
    need(isStringArray(fs.readRoots), 'filesystem.readRoots must be a string array');
    need(isStringArray(fs.writeRoots), 'filesystem.writeRoots must be a string array');
    if (isStringArray(fs.denyPatterns)) {
      for (const src of fs.denyPatterns) {
        try {
          new RegExp(src, 'i');
        } catch {
          errors.push(`filesystem.denyPatterns contains an invalid regex: ${src}`);
        }
      }
    } else {
      errors.push('filesystem.denyPatterns must be a string array');
    }
  }

  const sh = input.shell;
  if (!isRecord(sh) || !Array.isArray(sh.allowedCommands)) {
    errors.push('shell.allowedCommands must be an array');
  } else {
    sh.allowedCommands.forEach((rule: unknown, i: number) => {
      if (!isRecord(rule) || typeof rule.bin !== 'string' || rule.bin.length === 0) {
        errors.push(`shell.allowedCommands[${i}].bin must be a string`);
        return;
      }
      if (rule.subcommands !== undefined && !isStringArray(rule.subcommands)) {
        errors.push(`shell.allowedCommands[${i}].subcommands must be a string array`);
      }
      if (rule.deniedFlags !== undefined && !isStringArray(rule.deniedFlags)) {
        errors.push(`shell.allowedCommands[${i}].deniedFlags must be a string array`);
      }
    });
  }

  const sql = input.sql;
  if (!isRecord(sql)) {
    errors.push('sql must be an object');
  } else {
    need(isStringArray(sql.allowedStatements), 'sql.allowedStatements must be a string array');
    need(
      typeof sql.maxRows === 'number' && Number.isInteger(sql.maxRows) && sql.maxRows > 0,
      'sql.maxRows must be a positive integer',
    );
    need(isStringArray(sql.deniedTables), 'sql.deniedTables must be a string array');
    if (isStringArray(sql.deniedColumnPatterns)) {
      for (const src of sql.deniedColumnPatterns) {
        try {
          new RegExp(src, 'i');
        } catch {
          errors.push(`sql.deniedColumnPatterns contains an invalid regex: ${src}`);
        }
      }
    } else {
      errors.push('sql.deniedColumnPatterns must be a string array');
    }
  }

  const http = input.http;
  if (!isRecord(http)) {
    errors.push('http must be an object');
  } else {
    need(isStringArray(http.allowedHosts), 'http.allowedHosts must be a string array');
    need(isStringArray(http.allowedMethods), 'http.allowedMethods must be a string array');
    need(typeof http.requireHttps === 'boolean', 'http.requireHttps must be a boolean');
  }

  const email = input.email;
  if (!isRecord(email)) {
    errors.push('email must be an object');
  } else {
    need(
      isStringArray(email.allowedActions) && email.allowedActions.every((a) => (EMAIL_ACTIONS as string[]).includes(a)),
      `email.allowedActions must be a subset of ${EMAIL_ACTIONS.join(', ')}`,
    );
    need(isStringArray(email.allowedRecipientDomains), 'email.allowedRecipientDomains must be a string array');
    need(
      typeof email.maxRecipients === 'number' && Number.isInteger(email.maxRecipients) && email.maxRecipients >= 0,
      'email.maxRecipients must be a non-negative integer',
    );
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, policy: input as unknown as Policy };
}

export function findShellRule(policy: Policy, bin: string): ShellCommandRule | undefined {
  return policy.shell.allowedCommands.find((r) => r.bin === bin);
}
