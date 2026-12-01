/**
 * Core type definitions for the AgentWall firewall engine.
 * Everything in src/engine is pure TypeScript: no DOM, no network, no clock, no randomness.
 */

export type ToolKind = 'shell' | 'sql' | 'filesystem' | 'http' | 'email';

export type Verdict = 'ALLOW' | 'SANITIZE' | 'BLOCK';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type RiskLevel = 'minimal' | 'low' | 'medium' | 'high' | 'critical';

/** What a finding forces the verdict to do. `note` is informational only. */
export type Effect = 'block' | 'sanitize' | 'note';

export type StageId = 'ingest' | 'policy' | 'injection' | 'taint' | 'verdict';

export type Category =
  | 'filesystem'
  | 'shell'
  | 'sql'
  | 'http'
  | 'email'
  | 'injection'
  | 'secrets'
  | 'taint';

// ---------------------------------------------------------------------------
// Tool calls
// ---------------------------------------------------------------------------

export interface ShellCall {
  tool: 'shell';
  command: string;
}

export interface SqlCall {
  tool: 'sql';
  query: string;
}

export type FsOperation = 'read' | 'list' | 'write' | 'delete' | 'move' | 'chmod';

export interface FilesystemCall {
  tool: 'filesystem';
  operation: FsOperation;
  path: string;
  /** Destination for `move`. */
  destination?: string;
  /** Payload for `write`. */
  content?: string;
}

export interface HttpCall {
  tool: 'http';
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
}

export type EmailAction = 'read' | 'draft' | 'send' | 'forward';

export interface EmailCall {
  tool: 'email';
  action: EmailAction;
  to?: string[];
  cc?: string[];
  bcc?: string[];
  subject?: string;
  body?: string;
  attachments?: string[];
}

export type ToolCall = ShellCall | SqlCall | FilesystemCall | HttpCall | EmailCall;

// ---------------------------------------------------------------------------
// Agent context (provenance)
// ---------------------------------------------------------------------------

export type UntrustedOrigin = 'email' | 'web' | 'document' | 'ticket' | 'tool_output';

/** Content the agent has ingested that was NOT authored by the user or operator. */
export interface UntrustedSource {
  origin: UntrustedOrigin;
  label: string;
  content: string;
}

export interface AgentContext {
  /** The user's actual task, used for display only. */
  task?: string;
  untrusted?: UntrustedSource[];
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

export interface ShellCommandRule {
  bin: string;
  /** Allowed leading non-flag tokens, e.g. `run lint`. Omit to allow any subcommand. */
  subcommands?: string[];
  deniedFlags?: string[];
}

export interface Policy {
  id: string;
  name: string;
  /** Strict mode: anything that would be sanitized is blocked instead. */
  strict: boolean;
  filesystem: {
    cwd: string;
    homeDir: string;
    readRoots: string[];
    /** Empty means the filesystem is read-only. */
    writeRoots: string[];
    /** Case-insensitive regular expression sources matched against normalized paths. */
    denyPatterns: string[];
  };
  shell: {
    allowedCommands: ShellCommandRule[];
  };
  sql: {
    allowedStatements: string[];
    maxRows: number;
    deniedTables: string[];
    deniedColumnPatterns: string[];
  };
  http: {
    /** Exact host or `*.example.com` wildcard (subdomains only). */
    allowedHosts: string[];
    allowedMethods: string[];
    requireHttps: boolean;
  };
  email: {
    allowedActions: EmailAction[];
    allowedRecipientDomains: string[];
    maxRecipients: number;
  };
}

// ---------------------------------------------------------------------------
// Findings & results
// ---------------------------------------------------------------------------

export interface RuleDef {
  id: string;
  title: string;
  category: Category;
  stage: StageId;
  severity: Severity;
  effect: Effect;
  /** Contribution to the noisy-OR risk score, 0..1. */
  weight: number;
  citations: string[];
  policyPath?: string;
  remediation: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  category: Category;
  stage: StageId;
  severity: Severity;
  effect: Effect;
  weight: number;
  citations: string[];
  policyPath?: string;
  remediation: string;
  /** Short, secret-masked excerpts that triggered the rule. */
  evidence: string[];
  /** Where the evidence was found, e.g. `args.command` or `context:email:ap@vendor.test`. */
  locations: string[];
  detail: string;
}

export interface StageReport {
  id: StageId;
  label: string;
  caption: string;
  status: 'pass' | 'note' | 'sanitize' | 'block';
  findingIds: string[];
}

export interface SanitizeChange {
  ruleId: string;
  target: string;
  before: string;
  after: string;
}

export interface SanitizedOutput {
  call: ToolCall;
  context: UntrustedSource[];
  changes: SanitizeChange[];
}

export interface FirewallResult {
  verdict: Verdict;
  riskScore: number;
  riskLevel: RiskLevel;
  findings: Finding[];
  stages: StageReport[];
  sanitized: SanitizedOutput | null;
  summary: string;
  policyId: string;
  /** Deterministic fingerprint of (call, context, policy). Same input, same digest. */
  digest: string;
}

export interface EvaluateOptions {
  policy?: Policy;
  context?: AgentContext;
}
