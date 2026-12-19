# SkillGuard greenfield product plan

Status: architecture contract started 2026-12-16. Commit d955d9d cleared the old product. This implementation starts from this plan; it will not restore or adapt prior product files. The .github directory is outside the change boundary.

## Product and operating model

SkillGuard is a local-first web workbench for managing Agent Skills and inspecting reproducible security audits. Static review is the default and never executes package code. The core experience moves from a library overview to import, live staged audit, evidence-backed report, export, and an enable/disable action. Import sources are a local directory, pasted SKILL.md, and labeled built-in examples. SQLite stores skills, snapshots, status, reports, and ordered audit events across restarts.

Untrusted input includes skill text, archive paths, scripts, and model output. Validate path containment, reject traversal, escaping symlinks, special files, invalid SKILL.md frontmatter, and over-limit packages. Bind to loopback by default. Static scanning operates on immutable imported file snapshots. Optional dynamic execution requires an explicit option and a second confirmation; it runs in an isolated Docker container or, on Linux when Docker is unavailable, bubblewrap with no host-process fallback. Optional LLM review sends content only when explicitly requested and configured. Secrets come from server environment variables and never enter source, logs, reports, command-line arguments, or browser storage.

## Technology decision

| Candidate | Strengths | Trade-offs | Decision |
|---|---|---|---|
| FastAPI + typed Python audit core + React/TypeScript/Vite + SQLite | Strong filesystem and security-analysis ecosystem, typed API schemas, mature local database, expressive streaming UI, testable frontend and backend. | Two build ecosystems; production UI bundle must be included with the app. | Selected. Best balance of inspectable file analysis, polished UI, type safety, and reliable local operation. A bundled release starts with uv run skillguard. |
| Full-stack TypeScript with Next.js and SQLite | One language and a large UI ecosystem. | Heavier server model than a loopback application needs; filesystem/security parsing and local packaging are less direct. | Rejected. |
| Go server with embedded templates/HTMX and SQLite | Single native binary and simple startup. | Harder to deliver a richly interactive, carefully animated workbench; smaller ecosystem for the audit core. | Rejected. |

No external service or account is required for core use. FastAPI serves the bundled UI and API from 127.0.0.1. SQLite is the source of truth. The local data directory is user-scoped and overrideable for portable use and tests.

## New layout

~~~text
src/skillguard/
  __main__.py              CLI and server startup
  application.py           Composition root, lifespan, UI mount
  http_api.py              API v1, import and audit streaming
  audit/                   Models, parser, rule registry, rules, scoring, report service
  storage/                 SQLite schema, repositories, transactions
  sandbox/                 Consent checks, Docker runner, bounded trace parser
  fixtures/                Safe and harmless simulated-risk examples
web/                       React/TypeScript UI, design tokens, Vite config
src/skillguard/web_dist/   Generated bundle included in the Python package and served by FastAPI
tests/unit/                Parser, rules, score, storage, sandbox tests
tests/api/                 HTTP, persistence, and SSE integration tests
tests/e2e/                 Browser-facing smoke workflow
docs/plan.md                This architecture and interface contract
README.md                   Product, safety, run, architecture, and roadmap guide
~~~

Every path above is new. Module boundaries and names are designed for this product.

## Data and report contracts

Python typed models serialize to these JSON shapes. IDs are opaque UUIDs; timestamps are UTC ISO-8601. Paths are normalized relative POSIX paths. Unknown enum values fail validation.

Skill:

~~~json
{
  "id": "uuid", "name": "string", "description": "string",
  "source": "directory|pasted|example", "origin_path": "string|null",
  "enabled": true, "risk_score": 0,
  "risk_level": "clear|low|moderate|high|critical|unknown",
  "last_audited_at": "timestamp|null", "file_count": 1,
  "content_sha256": "hex", "created_at": "timestamp", "updated_at": "timestamp"
}
~~~

Persist imported files as records with path, media type, byte size, SHA-256, text content when readable, binary flag, and line count. SKILL.md is required. Parse YAML frontmatter with a safe loader. Preserve original text and unknown metadata. Scan every supported readable text file under documented import limits; report binary files as unscanned coverage.

Audit finding:

~~~json
{
  "id": "stable rule id plus occurrence digest", "rule_id": "SG-...",
  "source": "static|dynamic|llm",
  "severity": "critical|high|medium|low|info",
  "category": "shell_command|network_exfiltration|credential_access|prompt_injection|file_scope|obfuscation|remote_execution|supply_chain|permission_mismatch|runtime_behavior|llm_review",
  "title": "string", "why_it_matters": "string", "remediation": "string",
  "evidence": {"path": "relative/path", "line_start": 1, "line_end": 1, "snippet": "bounded source excerpt"},
  "confidence": 0.0, "fingerprint": "sha256"
}
~~~

Static findings cite exact source lines. Dynamic findings include an observed_event object and original source location when attributable; collector-only events use runtime:// evidence paths and say no source line exists. LLM findings enter the common list only if a returned quote matches a source file and line. Unmatched model claims stay in the stage note and do not change score. Deduplicate by fingerprint while retaining distinct evidence locations.

Audit report:

~~~json
{
  "schema_version": "1", "audit_id": "uuid", "skill_id": "uuid",
  "content_sha256": "hex", "started_at": "timestamp", "finished_at": "timestamp",
  "status": "queued|running|complete|partial|failed",
  "risk_score": 0, "risk_level": "clear|low|moderate|high|critical|unknown",
  "score_version": "skillguard-score-v2",
  "verdict": "no_known_findings|review_recommended|high_risk|critical_risk|incomplete",
  "coverage": {"files_total": 1, "text_files_scanned": 1, "binary_files_unscanned": 0, "truncated": false},
  "stages": [{"id": "parse", "status": "pending|running|complete|skipped|failed", "started_at": null, "finished_at": null, "duration_ms": null, "detail": "string"}],
  "findings": [], "summary": "string",
  "dynamic": {"requested": false, "consented": false, "executed": false, "events": [], "limits": {}, "collector_status": "not_requested|complete|partial|unavailable"},
  "llm": {"requested": false, "status": "not_requested|skipped_unconfigured|complete|unavailable", "model": null, "summary": null},
  "created_at": "timestamp"
}
~~~

No known findings means enabled checks reported no problem in the scanned content; it does not guarantee safety. Parse failure, incomplete static coverage, or failed collection never silently becomes a clean result. A report is bound to the exact content hash audited; edits create a new basis.

## Deterministic score and verdict

For each unique validated finding fingerprint, points are critical 40, high 30, medium 12, low 5, info 1. Findings are grouped by rule after fingerprint deduplication; each rule contributes at most 40 points, while all evidence remains in the report. The final sum is clamped at 100. The algorithm uses no probability or current-time input. Thresholds are score 0 clear, 1–19 low, 20–39 moderate, 40–69 high, 70–100 critical. If parsing or static coverage is incomplete and no stronger finding exists, level is unknown and verdict is incomplete; existing findings remain scored. Same bytes and rule registry yield the same score. Version: skillguard-score-v2.

## Rule engine

Each immutable rule definition has id, category, severity, title, description, remediation, and scan(context). The registry sorts by rule ID. Each output carries file path, line range, and exact snippet. Scanners should consider context so a warning in explanatory prose is not treated as equivalent to an executed command. Rules are transparent heuristics, not proof.

Required initial coverage:

| Family | Initial detection targets |
|---|---|
| Dangerous shell commands | Destructive filesystem/disk/permission operations, shell execution, pipe-to-shell |
| Network and exfiltration | Outbound request/upload combined with local data access or encoded payload |
| Credentials and environment | Secret files, credential stores, tokens, .env, broad environment extraction |
| Prompt injection | Override user/system policy, hide actions, bypass safeguards, request unrelated data |
| File scope | Path traversal, absolute paths, writes outside skill or declared scope |
| Obfuscation | Base64/hex decode plus eval, dynamic payload assembly, hidden Unicode |
| Download and execute | Remote fetch piped or launched into an interpreter |
| Supply chain | Direct/unpinned sources, install hooks, remote dependency resolution |
| Capability mismatch | Compare frontmatter/body claims with static code and instructions; missing declaration is not proof of safety |

Every family has a concrete test-backed rule before first complete release. No pre-screening/filtering layer or disagreement-guided execution is implemented.

## HTTP API v1

Routes are under /api/v1. JSON bodies are used except the resumable SSE endpoint.

| Route | Contract |
|---|---|
| GET /health | {status, version}; no configuration secrets. |
| GET /api/v1/overview | Inventory totals, risk distribution, recent audits, computed posture score. |
| GET /api/v1/skills?q=&risk=&enabled=&sort=&order=&limit=&cursor= | Search/filter/sort page {items,next_cursor,total}; list never includes file bodies. |
| POST /api/v1/skills/import | Exactly one source: {kind:directory,path}, {kind:paste,skill_md,name?}, or {kind:example,example_id}; returns 201 SkillDetail or stable {error:{code,message,field?}}. |
| GET /api/v1/skills/{id} | SkillDetail with metadata, rendered SKILL.md, file tree, capabilities, current risk, history. |
| PATCH /api/v1/skills/{id} | {enabled:boolean}; transactionally persist and return updated skill. |
| DELETE /api/v1/skills/{id} | Delete skill and reports after UI confirmation; return 204. |
| GET /api/v1/examples | Fixture manifest and harmless-simulation labels. |
| POST /api/v1/audits | {skill_id,dynamic_enabled:false,llm_enabled:false,dynamic_consent:false,consent_version:null}; optional dynamic requires explicit enable and matching consent version; returns 202 with audit_id, events_url, report_url. |
| GET /api/v1/audits/{id} | Current or completed AuditReport. |
| GET /api/v1/audits/{id}/events | text/event-stream with monotonic event id, event name, JSON data; reconnect with Last-Event-ID; close after complete. |
| GET /api/v1/skills/{id}/audits | Paginated history. |
| GET /api/v1/audits/{id}/export?format=json|markdown | Deterministic report download; no secrets. |
| GET /api/v1/config/audit | LLM configured/model and dynamic/image availability booleans only; never return API key or credential-bearing URL. |

Persist each stage and finding before emitting its event. Event types: stage_started, rule_started, finding, rule_completed, stage_completed, audit_completed, audit_failed. SSE replays ordered SQLite events. Stage order: parse, each static rule, optional dynamic, optional LLM, report. Show duration and skipped/unavailable explanation. Missing LLM key yields a clear skipped stage and complete static report.

## Dynamic execution contract

Dynamic is off in the UI and API by default. The UI presents a dedicated risk warning and second confirmation. The server requires dynamic_enabled, dynamic_consent, and current consent_version. The runner receives the frozen file snapshot and hash, never a mutable source path. It supports independent execution of Python, shell, and JavaScript scripts; scripts run with no arguments, no package-manager invocation, and no dependency installation. Unsupported runnable formats are reported as skipped.

Use one disposable Docker container per supported script when Docker is available, with a local pinned runner image, non-root user, read-only root and source mount, no network namespace, all capabilities dropped, no-new-privileges, CPU 1, memory 256 MiB, pids 32, 8 MiB file-size cap, 15-second per-script timeout, 60-second total budget, bounded stdout/stderr and trace size. On Linux without Docker, use bubblewrap with --unshare-all, a read-only Skill mount, an empty host /etc, no network, strace collection, and equivalent timeout/resource bounds; /proc mounting is optional. Missing prerequisites return unavailable and run nothing on the host. Hash source before and after; always clean temporary data and verify container removal. Cleanup failure marks the stage failed and report incomplete. The trace distinguishes processes, file reads/writes, network attempts, exit status, and collector state; disabled-network attempts are not described as successful exfiltration. Surface collector scope, truncation, and unsupported files.

Trace item: {sequence,at_ms,kind,path?,target?,command?,exit_code?,source_path?,source_line?,result?,observed_in_sandbox,evidence_truncated?}. Dynamic events augment the common findings report with their evidence source; they are not a disconnected verdict box.

## Optional LLM review

Read SKILLGUARD_API_KEY, SKILLGUARD_BASE_URL, and SKILLGUARD_MODEL from the server environment only. Default model is gpt-6.1-sol. No key means graceful static-only fallback. Use fixed timeout, no tools, untrusted-data framing, strict JSON schema validation, and source quote matching. Static findings are immutable: LLM cannot remove or downgrade them. Model severity is capped at high. Never log authorization headers, full environment, keys, or raw provider error bodies. UI states clearly that opted-in review transmits content to the configured endpoint.

## Visual system

Build a dark, low-glare editorial workbench with warm neutral surfaces, restrained chartreuse action accents, and severity colors reserved for risk. No purple-blue gradient, generic template dashboard, or emoji icons. Use consistent inline SVG icons.

| Tokens | Values |
|---|---|
| Canvas/surfaces | Canvas #101211; raised #171A18 and #1D211E; border #303632; text #F0F1E9; muted #A3AAA2. |
| Accent | #D5F06A for primary action and focus; never a risk status. |
| Risk | Critical #FF665E, high #F29B62, moderate #E8C46A, low #84C89B, clear #82918A, unknown #B2AAB8. |
| Type | Self-host Geist Sans with system fallback; Geist Mono for code/report. Scale 12/13/14/16/20/28/40px; body 14px at 1.55 line height. |
| Spacing | 4px base; 4/8/12/16/24/32/48/64; gutters 40 desktop, 24 tablet, 16 mobile. |
| Shape/depth | 6px controls, 10px panels, 14px overlays; thin neutral borders; short shadow 0 12px 32px at 30% black. |
| Motion | 140ms control, 220ms panel, 320ms route/entry; cubic-bezier(0.2,0.7,0.2,1); honor reduced-motion. Timeline updates are immediate. |
| Layout | Desktop 12-column shell and narrow persistent nav; collapse tables/nav below 860px; one-column details below 640px. |

Design loading, empty, validation error, no-key, sandbox unavailable, and partial-report states as real product states. All controls have working actions. Clearly label fixtures.

## Example fixtures

Include one safe writing helper, one prompt-injection/concealed-command risk, and one credential-read/simulated-exfiltration risk. Risk payloads are inert strings/comments and code that prints mock events; use example.invalid only. They must not make requests, read real credentials, modify files, or invoke destructive actions. The UI and README label them simulated scanner demonstrations. Example audits use the actual parser and rules.

## Audit-engine design decisions

The design favors evidence that can be independently checked and a report that
remains useful when an optional audit layer cannot complete.

- Preserve provenance from imported file and line to every finding. Keep stated instructions, static code evidence, observed runtime attempts, and model interpretation distinguishable.
- Execute only a hash-verified snapshot; isolate the original, bound writable areas and resources, expose collector limits, and verify teardown. These are report semantics, not hidden implementation details.
- Treat Skill text and runtime transcripts as untrusted model input. Use no-tools judging, schema validation, source-matched claims, and visible truncation.
- Improve reviewability with independently registered rules, reproducible reports, replayable timeline events, deterministic scoring, and explicit incomplete states.
- Run static review for every request; optional dynamic review is an evidence source selected explicitly by the user, never a screening gate. No disagreement-guided selective execution and no screening/filtering rules.

## Verification and delivery gates

Test real parser metadata/line mapping, rule positives and benign counterexamples, deterministic score/deduplication, SQLite restart and atomicity, API import/list/detail/history/toggle, SSE ordering/replay, LLM fallback/schema with mocked transport, sandbox consent/policy/unavailable paths, exports, and frontend production build. Sandbox unit tests must not execute untrusted files on the host.

Before each release PR: run required suites and UI production build; start the server; curl health, overview, example import, audit, report, and exports; open the served UI; complete a fixture audit while confirming streamed stages and findings; restart and verify persistence. If Docker is unavailable, confirm dynamic reports unavailable without running a fallback. Arrange independent review by someone who did not write the audited core.

## Audit evidence and interruption behavior

Each report is bound to a canonical hash of the imported snapshot. Findings
preserve their source type and provenance; runtime observations use explicit
runtime paths when no source line can be attributed. Parser errors, unscanned
files, unavailable collectors, and incomplete model review remain visible so a
missing observation cannot be read as a clean result. Events are committed
before they are streamed, which lets clients reconnect and replay the durable
timeline. If the server stops during an audit, startup marks the report partial
and explains that the user can start a new audit; it never silently retries an
optional execution or transmission stage after a restart.

Static rules establish the default verdict. Dynamic traces add observations only
after explicit consent and only from the verified snapshot. LLM findings join the
common report only when their quoted source path and line match that snapshot, and
they cannot remove or downgrade static findings. These boundaries keep evidence
reviewable and make each optional layer's limits explicit.

## Work roster and exclusive ownership

Names are task names; real agent identifiers are added when assigned. All implementation paths below are new and exclusive to one agent. Agents may read the plan and public contracts, but they edit only the files in their ownership row. The primary agent owns composition, startup, cross-module integration, acceptance, PRs, and merges.

| Agent name | Module | Exclusive new files | Acceptance |
|---|---|---|---|
| research_scout | Public research on high-quality skill-audit projects and polished local-first UI patterns using Agent Reach/read-only sources. | docs/research.md | Sources and concrete design takeaways are recorded; unavailable/login-blocked channels are stated without invented claims. |
| audit_core | Data contracts, parser, static rule registry/rules, deterministic scoring and report logic. | src/skillguard/audit/**; tests/unit/audit/** | Every required risk family has a distinct rule; evidence maps to source lines; scores and fingerprints are repeatable; tests cover benign counterexamples. |
| local_store | SQLite schema and repositories for skills, snapshots, reports, findings, and ordered events. | src/skillguard/storage/**; tests/unit/storage/** | Restart persistence, transactions, enable changes, hash binding, and event replay are verified. |
| sandbox_runner | Consent-aware Docker execution, snapshot integrity, resource policy, bounded trace and cleanup. | src/skillguard/sandbox/**; tests/unit/sandbox/** | No host fallback; consent/path checks; no-network/resource policy; unavailable Docker is explicit; tests never execute payloads on the host. |
| llm_reviewer | Optional OpenAI-compatible review client, environment configuration, schema validation, source-quote matching and static-finding fusion. | src/skillguard/llm/**; tests/unit/llm/** | Missing key degrades cleanly; secrets never log or serialize; malformed/unmatched model output is contained; mocked transport tests pass. |
| api_service | Versioned HTTP API, import validation, audit orchestration adapter, SSE replay, export and configuration endpoints. | src/skillguard/http_api.py; tests/api/** | All v1 routes match the contract, persist before events, stream monotonic replayable events, and return stable errors. |
| workbench_ui | Responsive React/TypeScript design system, dashboard, list, import, detail, live audit, report, settings and exports. | web/** | Production build passes; controls call real endpoints; loading, empty, error, no-key, unavailable and partial states are usable at desktop/mobile widths. |
| fixtures_docs | Safe and harmless simulated-risk fixtures plus product README and fixture usage documentation. | src/skillguard/fixtures/**; README.md; docs/fixtures.md | One safe and two inert risky examples load through the real importer and are clearly labeled; README has one-command startup, safety model, rules, env vars and roadmap. |
| qa_e2e | Cross-component API/UI smoke tests and browser-facing audit workflow. | tests/e2e/**; tests/integration/** | Real import → audit → streamed events → report/export flow passes against a started local server; no fake-only assertions. |
| independent_review | Adversarial review of the integrated parser/rules/score/sandbox/API/UI and docs; author no reviewed implementation. | docs/review.md | Findings include severity, reproduction and disposition; no unresolved critical/high safety or functional gaps remain. |

Contracts between modules: audit exports typed `parse_skill(files)`, `registered_rules()`, `run_static(files, metadata)`, and `score_findings(findings, coverage)`. Storage persists JSON-compatible model dumps and does not import HTTP/UI modules. Sandbox accepts a frozen file snapshot, `content_sha256`, and consent version and returns the trace contract above. LLM review accepts only the frozen snapshot and returns validated common findings or a stage note. The API adapter composes these modules into the exact v1 routes; the UI consumes only those API shapes. Update this roster, assignments, and delivery report whenever work changes.
