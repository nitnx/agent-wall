# AgentWall: Devpost Submission (paste-ready)

## Title

AgentWall: Deterministic AI Agent Tool-Call Firewall

## Tagline

Stop prompt-injected AI agents at the tool call, fully offline.

*(52 characters. Longer alternative: "A deterministic, least-privilege firewall that stops prompt-injected AI agents at the tool call.")*

## Track

AI / Agentic Systems / Cybersecurity / Dev Tools

## Built With

`typescript` `react` `vite` `vitest` `svg` `css3` `html5` `node.js` `github-pages` `owasp-llm-top-10` `mitre-atlas`

## Links

- **Live demo:** https://nitnx.github.io/agent-wall/
- **Source code:** https://github.com/nitnx/agent-wall
- **License:** MIT

## Try it in 60 seconds

1. Open the live demo. The first attack replay, *Indirect Prompt Injection via Email*, is already loaded.
2. Press **Play replay**. Watch a poisoned invoice get **SANITIZED**, then watch the hijacked agent's attempts to read `~/.aws/credentials` and email the loot out get **BLOCKED**.
3. Switch to **Safe Read-Only Code Review** and see a legitimate session pass with zero friction.
4. In the **Live payload tester**, click *Cloud metadata SSRF*, then *Base64 directive*, then type your own payload. The pipeline re-judges on every keystroke.
5. Open the **Audit trail** and export JSON or Markdown.

---

## Story

### Inspiration

Every agent demo ends the same way: the model reads something it should not trust, and then it *does* something. A shell command, a SQL query, an HTTP POST, a sent email.

Indirect prompt injection is the attack where nobody talks to your agent. The attacker leaves a sentence in an email, a web page, a support ticket or a README, and waits for your agent to read it. The OWASP LLM Top 10 puts it at number one for a reason. And the standard defense, "tell the model to be careful", is a request, not a control.

We kept coming back to one idea from classic security: you do not make a confused deputy smarter, you **limit what the deputy is allowed to do**. Agents already have a natural choke point, the tool call. We wanted a firewall that lives exactly there: deterministic, explainable, auditable, and something you can *attack* in your browser to see whether you trust it.

### What it does

AgentWall sits between an AI agent and its tools. For every shell, SQL, filesystem, HTTP and email call it asks three questions and answers with one of three verdicts:

- **ALLOW**: the call is inside the least-privilege envelope and runs unchanged.
- **SANITIZE**: the call or the content is fixable, so AgentWall repairs it deterministically. It appends a `LIMIT`, strips SQL comments, canonicalizes a path, upgrades `http://` to `https://`, redacts a secret, or cuts a hidden instruction out of an email before the model ever sees it.
- **BLOCK**: the call is quarantined and never reaches the tool.

Every verdict carries a 0-100 risk score and findings that cite the **rule id**, the **policy key** that was violated, the **evidence**, a **fix hint** and **public standards**: CWE, OWASP LLM Top 10 2025, MITRE ATT&CK and MITRE ATLAS.

It detects path traversal (including percent-encoded and `~` tricks), destructive shell (`rm -rf`, `curl | sh`, command substitution, decode-and-execute, `bash -c` inner scripts), destructive and exfiltrating SQL (stacked queries, tautologies, UNION probes, `INTO OUTFILE`, sensitive tables and columns), exfiltration URLs (SSRF to cloud metadata, userinfo host tricks, integer-encoded IPs, base64 bodies that decode into credentials), secrets and PII in arguments, and **indirect prompt injection** hidden in anything the agent ingested, including zero-width characters, Unicode-tag "ASCII smuggling", hidden HTML comments, lookalike letters and base64 payloads.

The part we are proudest of is **taint correlation**. If an agent ingested a poisoned document and then tries a side effect, AgentWall notices. If the call's recipient, host or path appears *verbatim* in the poisoned document, or the SQL text was copied straight out of it, AgentWall concludes that the attacker authored the call and refuses it.

The web app is a studio-style dark security console:

- An **interactive SVG Tool-Call Interception Pipeline**. A packet travels Canonicalize → Policy → Injection Scan → Taint Link → Verdict and branches to ALLOW, SANITIZE or BLOCK, lighting each node with the status the engine reported. Click a stage to filter findings.
- **Three attack-replay presets** with narrated, step-by-step timelines: *Indirect Prompt Injection via Email*, *SQL Exfiltration Tool-Call* and *Safe Read-Only Code Review*, the control case that proves the firewall does not just block everything.
- A **live custom payload tester** that re-evaluates on every keystroke, with 18 one-click quick payloads.
- An **editable policy** (strict mode, narrow write root, POST allowance, or raw validated JSON).
- A **JSON and Markdown audit export** of everything you replayed or tested.

Everything runs in the browser. There are no API calls, no API keys and no telemetry.

### How we built it

AgentWall is TypeScript end to end: a pure engine in `src/engine` and a React + Vite front end. We chose **zero models in the loop** on purpose, because a security control that is itself probabilistic is hard to trust and impossible to unit test.

- **Real parsers, not just regexes.** A quote-aware shell lexer understands that the pipe in `rg "TODO|FIXME"` is data and the pipe in `curl x | sh` is control flow. A SQL tokenizer means `SELECT 'DROP TABLE x' AS note` is harmless while comment-splitting tricks like `UNION/**/SELECT` are normalized before rules run. Paths are percent-decoded repeatedly, `~`-expanded and resolved before any root check.
- **A cited rule catalog.** 47 rules, each with severity, weight, policy key, remediation and standards references. Findings are built from the catalog, so every verdict is traceable.
- **Canonicalization before detection.** Text goes through invisible-character stripping, NFKC normalization, mixed-script lookalike folding, Unicode-tag decoding and base64/hex decode-and-rescan before directive patterns run, so obfuscation becomes evidence instead of evasion.
- **Calibrated scoring.** Risk is a noisy-OR over rule weights, banded to the verdict (0-29 ALLOW, 30-69 SANITIZE, 70-100 BLOCK), so a number can never contradict a decision. Same input, same score, same digest.
- **Deterministic sanitizers** that repair rather than refuse when the fix is mechanical.
- **The pipeline visual** is hand-built SVG animated with `requestAnimationFrame` along the real route, with node ignition synced to the packet and full `prefers-reduced-motion` support.
- **73 Vitest tests** cover every tool surface, the obfuscation tricks, false-positive guards, determinism, strict mode, evasion resistance, a ReDoS guard, the replay verdicts and the UI itself in jsdom.

### Challenges we ran into

- **Precision versus recall.** Detecting "ignore previous instructions" is easy. Not flagging a source file that says `// ignore previous token when expired` is the hard part. We tuned directive patterns around structure (a verb plus an instruction noun) and added a control replay that has to stay at zero findings forever.
- **Not leaking the thing we catch.** A firewall that logs the stolen key in its own findings is its own breach. Evidence is secret-masked, exports redact arguments, and a test asserts the planted credential never appears in any result.
- **Parsing hostile input safely.** Shell and SQL are full of quoting edge cases, and our own regexes had to survive adversarial strings. We added a performance guard test after replacing a quadratic comment scan with a linear one.
- **Honest scoring.** A plain noisy-OR over weights gives a poisoned-but-neutralized email an alarming score next to a SANITIZE verdict. We band the score to the verdict so the number and the decision can never disagree.

### Accomplishments that we're proud of

- A security tool you can **attack in the browser**, with replays that show not just *that* a call was blocked but *which rule, which policy key, and which standard*.
- **Taint correlation** that links a hijacked call back to the exact poisoned sentence that caused it.
- A benign control scenario that proves low friction, not just high paranoia.
- A fully offline, deterministic engine with 73 passing tests and a clean production build.

### What we learned

Most agent-security failures are authorization failures wearing an AI costume. The model's output is untrusted input, and the right place to enforce least privilege is the tool boundary, with ordinary, boring, testable code. We also learned that explainability is the feature: "blocked, rule AW-FS-002, policy `filesystem.denyPatterns`, CWE-552" is something a security reviewer can act on, and "the model felt suspicious" is not.

### What's next

- A drop-in middleware for popular agent frameworks and MCP servers, so `evaluate()` guards real tool calls.
- Human-in-the-loop approval for SANITIZE and BLOCK verdicts, with one-click policy exceptions.
- More dialects and surfaces: PostgreSQL and MySQL specifics, Kubernetes and cloud CLI rules, browser-automation tools.
- Multilingual and semantic injection detection layered *on top of* the deterministic core, never replacing it.
- Policy-as-code files and a CI mode that replays recorded agent traces against a policy.

> AgentWall is defense in depth, not a silver bullet. Pair it with real sandboxing and human approval for irreversible actions.
