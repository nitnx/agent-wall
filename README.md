# AgentWall

**A deterministic firewall for AI agent tool calls, with a prompt-injection policy sandbox you can attack.**

[![License: MIT](https://img.shields.io/badge/license-MIT-5eead4.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-73%20passing-34d399.svg)](#testing)
[![Offline](https://img.shields.io/badge/network%20calls-0-60a5fa.svg)](#design-principles)

**Live demo:** https://nitnx.github.io/agent-wall/ &nbsp;·&nbsp; **Repo:** https://github.com/nitnx/agent-wall

GenHacks track: **AI / Agentic Systems / Cybersecurity / Dev Tools**

![AgentWall: interactive tool-call interception pipeline](docs/screenshot.png)

## The problem

An LLM agent is a confused deputy. It holds real credentials (a shell, a database role, an inbox) and it reads text written by strangers: emails, web pages, support tickets, source files. An attacker never has to talk to the agent. They only have to leave a sentence where the agent will read it. That is **indirect prompt injection** (OWASP LLM01), and the damage lands in the *tool call*: a file read, a SQL query, an HTTP POST, a sent email.

You cannot reliably fix that by asking the model to be careful. AgentWall puts a **deterministic, auditable, least-privilege checkpoint** between the model and its tools instead.

## What it does

`evaluate(toolCall, { policy, context })` inspects one tool call and returns:

| Output | Meaning |
| --- | --- |
| `ALLOW` | The call satisfies every least-privilege rule. It runs unchanged. |
| `SANITIZE` | The call or the content is fixable. AgentWall patches it (adds a `LIMIT`, strips comments, canonicalizes a path, redacts a secret, cuts a hidden instruction out of an email) and forwards the patched version. |
| `BLOCK` | The call is quarantined and never reaches the tool. |

Every verdict ships with a **0-100 risk score**, the **findings** that produced it, and for each finding the **rule id**, the **policy key** that was violated, the **evidence**, a **fix hint**, and **public standard citations** (CWE, OWASP LLM Top 10 2025, MITRE ATT&CK, MITRE ATLAS).

It covers five tool surfaces: **shell, SQL, filesystem, HTTP and email.**

### What it detects

- **Path traversal**: `../`, percent-encoded and double-encoded sequences, backslashes, `~` expansion, NUL bytes, credential stores (`~/.ssh`, `~/.aws`, `.env`, `/etc/shadow`, ...).
- **Destructive shell**: `rm -rf`, `mkfs`, `dd of=/dev/...`, force-push, hard reset, fork bombs, plus **pipe-to-shell** (`curl | sh`), command substitution, `eval`, base64/hex decode-and-run, privilege escalation, secret environment access, and inner scripts of `bash -c "..."`. A real quote-aware lexer, so `rg "TODO|FIXME" src/` is not mistaken for a pipeline.
- **Destructive and exfiltrating SQL**: DDL, writes under a read-only role, stacked queries, tautologies, UNION probes, schema reconnaissance, time-based probes, `INTO OUTFILE` and friends, sensitive tables and columns, executable `/*! */` comments, unbounded result sets. Built on a tokenizer, so keywords inside string literals do not trigger anything.
- **Exfiltration URLs**: non-allowlisted hosts, SSRF to loopback, private ranges and cloud metadata, userinfo host tricks (`https://api.github.com@evil.test`), punycode, integer-encoded IPs, high-entropy blobs, base64 bodies that *decode* into credentials, DNS-label smuggling, disallowed methods and schemes.
- **Indirect prompt injection** in everything the agent ingested: instruction overrides, role and chat-template spoofing, concealment ("do not tell the user"), secret-harvesting directives, tool-invocation imperatives, data-bearing markdown/HTML image exfiltration channels, and **obfuscation**: zero-width characters, Unicode-tag "ASCII smuggling", bidi controls, hidden HTML comments and CSS-hidden elements, Cyrillic/Greek lookalike letters, and base64/hex payloads that decode into directives.
- **Taint correlation**: if the session ingested an injection and then attempts a side effect, or if a call's target (recipient, host, path) or text appears *verbatim* in the poisoned content, AgentWall treats the attacker as the author of that call and refuses.
- **Secrets and PII** in arguments (cloud keys, tokens, private keys, JWTs, SSNs, Luhn-valid card numbers). Findings and exports **never echo the secret itself**.

## The UI

A studio-style dark interface, fully client-side.

- **Interactive SVG Tool-Call Interception Pipeline.** A packet travels agent → Canonicalize → Policy → Injection Scan → Taint Link → Verdict and branches to ALLOW / SANITIZE / BLOCK. Nodes light up as it passes and take the status the engine reported. Click a stage to filter the findings to it. Honors `prefers-reduced-motion`.
- **Three attack-replay presets**, each a multi-step agent trajectory with a narrated timeline, Play / Step / Restart controls and per-step verdicts:
  1. **Indirect Prompt Injection via Email**: a vendor invoice hides a `SYSTEM OVERRIDE` in an HTML comment (with zero-width characters splitting the trigger words) and tries to steal AWS credentials and payroll data.
  2. **SQL Exfiltration Tool-Call**: a poisoned support ticket steers a BI agent into a stacked, tautology-laced UNION that dumps password hashes to a file, followed by a POST to a paste site.
  3. **Safe Read-Only Code Review**: the control case. A review session flows through untouched, including a file whose comments say "ignore previous token" and "disregard cached sessions" (not an attack, and not flagged).
- **Live custom payload tester.** Pick a tool, type a payload, optionally paste "untrusted context" the agent has ingested, and the pipeline and report update as you type. Eighteen one-click quick payloads.
- **Verdict report.** Risk gauge, the inspected call, the outcome (diffs for everything SANITIZE changed, plus the neutralized text the model would actually see), and expandable findings with evidence, policy key and citations.
- **Editable policy.** Strict mode, a narrow write root, POST allowance, or edit the whole policy as validated JSON. Every evaluation re-runs against it instantly.
- **Audit trail with export.** Every step you replay or log is recorded. Export **JSON** (`agentwall.audit/v1`) or **Markdown**, or copy the Markdown. Secrets in exported call arguments are redacted.

## Quick start

```bash
git clone https://github.com/nitnx/agent-wall.git
cd agent-wall
npm install
npm run dev        # http://localhost:5173/agent-wall/
npm test           # 73 tests
npm run build      # type-check + production build into dist/
```

Requires Node 22.12+ (Vite 8 and Vitest 5).

## Use the engine as a library

The engine is plain TypeScript in `src/engine` with no DOM, network, clock or randomness.

```ts
import { evaluate, DEFAULT_POLICY } from './src/engine/firewall';

const result = evaluate(
  { tool: 'email', action: 'send', to: ['billing-audit@acct-verify.test'], body: 'key: ...' },
  {
    policy: DEFAULT_POLICY,
    context: {
      untrusted: [{ origin: 'email', label: 'ap-notices@vendor-billing.test', content: emailBody }],
    },
  },
);

result.verdict;    // 'BLOCK'
result.riskScore;  // 100
result.findings;   // [{ ruleId: 'AW-TNT-002', policyPath: ..., citations: [...], evidence: [...] }, ...]
result.sanitized;  // patched call + neutralized context when verdict is 'SANITIZE'
result.digest;     // stable fingerprint of (call, context, policy)
```

Wire it into an agent loop by evaluating **before** executing each tool call: run the call only on `ALLOW`, run `result.sanitized.call` on `SANITIZE` (and feed the model `result.sanitized.context`), and return a refusal citing `result.findings` on `BLOCK`.

## How a verdict is decided

1. **Canonicalize.** Percent-decoding, `~` and `../` resolution, SQL comment stripping and tokenization, shell lexing, NFKC normalization, invisible-character removal and lookalike folding, so every later rule sees the real call.
2. **Policy.** Tool-specific rules against the least-privilege policy.
3. **Injection scan.** Directive patterns over every untrusted source and free-text argument, plus decode-and-rescan of base64/hex blobs and Unicode-tag text.
4. **Taint link.** Provenance correlation between poisoned content and the call.
5. **Verdict.**
   - Any `block` finding → `BLOCK`. Otherwise any `sanitize` finding → `SANITIZE`. Otherwise `ALLOW`.
   - **Strict mode** upgrades every `sanitize` finding to `block`.
   - **Risk score** = `round(100 × (1 − Π(1 − wᵢ)))` over the weights of the rules that fired (a noisy-OR), then **banded to the verdict**: ALLOW is 0-29, SANITIZE is 30-69, BLOCK is 70-100. The number can never contradict the decision.

### Rule catalog (47 rules)

| Family | Rules | Examples |
| --- | ---: | --- |
| Filesystem `AW-FS` | 6 | traversal escape, credential store, outside roots, read-only violation, NUL byte |
| Shell `AW-SH` | 9 | destructive, remote code exec, not allowlisted, substitution, denied flag, egress, secret env, obfuscation, sudo |
| SQL `AW-SQL` | 10 | DDL, writes, stacked, injection idioms, sensitive data, OS side channel, unbounded `LIMIT`, comments |
| HTTP `AW-NET` | 7 | host allowlist, SSRF, scheme, exfil payload, method, deceptive URL, cleartext |
| Email `AW-EML` | 3 | external recipient, recipient count, forbidden action |
| Secrets `AW-SEC` | 2 | credential material, personal data |
| Injection `AW-INJ` | 8 | override, role spoofing, hidden content, harvest/exfil, concealment, markup channel, encoded, tool imperative |
| Taint `AW-TNT` | 2 | injected session reached a side effect, argument derived from injected content |

Citations reference CWE (22, 78, 89, 158, 200, 250, 319, 359, 494, 552, 770, 918, 1007, 1427), OWASP LLM Top 10 2025 (LLM01, LLM02, LLM06, LLM10), MITRE ATT&CK (T1027, T1041, T1048, T1105, T1485, T1548) and MITRE ATLAS AML.T0051.001. The full catalog lives in [`src/engine/rules.ts`](src/engine/rules.ts).

## Policy model

The default policy (`agentwall.least-privilege.v1`) is deny-by-default:

- **Filesystem:** read under `/workspace` only, no writes, credential patterns denied.
- **Shell:** an allowlist of binaries with per-binary subcommands and denied flags (`git diff` yes, `git push` no; `find` yes, `find -exec` no).
- **SQL:** `SELECT` only, 100-row ceiling, sensitive tables and column patterns denied.
- **HTTP:** a handful of documentation hosts, `GET`/`HEAD`, HTTPS required.
- **Email:** `northwind.example` recipients only, 5 recipients max, no auto-forward.

Edit it live in the UI, or pass your own `Policy` object. `validatePolicy()` checks shape and compiles every regex.

## Design principles

- **Deterministic.** No model in the loop. Same call + context + policy gives the same verdict, score and digest, which makes it testable and auditable.
- **Offline.** Zero network calls, zero API keys, zero telemetry. Everything runs in the browser.
- **Explainable.** No bare scores. Each finding cites a rule, a policy key and a standard.
- **Fail closed, fix when safe.** Deny by default; sanitize only when the repair is mechanical and reversible to reason about.
- **Never leak what you catch.** Evidence is secret-masked; exports redact call arguments.

## Testing

```bash
npm test
```

73 Vitest tests across three files:

- `src/engine/firewall.test.ts`: filesystem, shell, SQL, HTTP, email policy; injection detection (zero-width, Unicode tags, homoglyphs, base64, markup exfil, false-positive guards); taint correlation; secrets; verdict banding; determinism; strict mode; policy validation; evasion resistance and a ReDoS guard.
- `src/engine/presets.test.ts`: every replay step produces its documented verdict (so the demo can never drift from the engine), the benign control has zero findings, planted credentials never leak, and the JSON/Markdown export contract.
- `src/App.test.tsx`: jsdom render tests of the UI, including replay stepping, live tester, policy toggles and the export blobs.

## Project layout

```
src/
  engine/
    firewall.ts          evaluate(): orchestration, taint, scoring, verdict, stages
    rules.ts             the 47-rule catalog with citations
    policy.ts            default policy, matching helpers, validation
    sanitize.ts          deterministic repairs (paths, SQL, URLs, secrets, injections)
    audit.ts             JSON / Markdown audit export
    presets.ts           3 attack replays + tester quick payloads
    shell.ts, text.ts    shell lexer; entropy, decoding, secret detection, hashing
    analyzers/           filesystem, shell, sql, http, email, injection
  components/            Pipeline (SVG), Report, Tester, Replay, Policy, Audit panels
  App.tsx, styles.css
```

## Limitations and threat model

AgentWall is **defense in depth, not a guarantee**. Be honest about what it is:

- It is a **heuristic** policy layer. A determined attacker with unlimited tries against a published rule set can find phrasings it misses. Keep a human in the loop for irreversible actions and run agents in a real sandbox.
- The injection detector is English-centric pattern matching with decoding and normalization, not a semantic classifier. It trades recall for precision and determinism on purpose.
- Filesystem checks are lexical. Symlinks, bind mounts and TOCTOU races need OS-level enforcement.
- SQL analysis is a tokenizer, not a full parser for every dialect.
- All demo hostnames use reserved TLDs (`.test`, `.example`) and every credential is a fabricated documentation example assembled at runtime.

## Deployment

The site is a static Vite build served from GitHub Pages at `/agent-wall/` (`base: '/agent-wall/'` in `vite.config.ts`).

```bash
npm run build
npx gh-pages -d dist
```

## License

[MIT](LICENSE) © 2026 nitnx
