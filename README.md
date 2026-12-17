# SkillGuard

SkillGuard is a local-first workbench for managing Agent Skills and reviewing their security. Import a Skill from a directory, pasted SKILL.md, or an included example, then follow a staged audit as it produces file-and-line evidence. Static review runs locally by default. Optional sandbox execution and optional LLM review are separate, explicit choices.

## Quick start

Requirements: Python 3.12+ and uv. Node.js 20+ is needed only to rebuild the frontend. The app serves its built-in web interface on loopback and stores its library in a local SQLite database.

Run the app with:

    uv run skillguard

Open http://127.0.0.1:8765 in a browser. The server binds to loopback by default. It needs no external service, account, or API key for import, static audits, reports, or exports.

For development, use the repository's pinned Python and web dependencies:

    uv sync --extra dev
    cd web && npm install && npm run build && cd ..
    uv run skillguard

The first command installs the app and its test tools; the web build creates the assets served by the local app. Run the Python suite with uv run pytest and check the frontend with cd web && npm run build.

## What you can do

- See inventory totals, risk distribution, recent audits, and the current library posture.
- Search, filter, sort, enable, and disable Skills; inspect their metadata, rendered SKILL.md, file tree, declared capabilities, and audit history.
- Import a directory, paste SKILL.md, or add one of three clearly labeled built-in examples.
- Watch parsing, each static rule, optional dynamic execution, optional LLM review, and report generation progress. Findings appear as the audit records them.
- Expand findings by severity, inspect source evidence, and export a report as JSON or Markdown.

## Three evidence stages

1. **Static review (default).** SkillGuard parses frontmatter and scans supported text files in an immutable imported snapshot. Registered rules cover destructive shell commands, network/data egress, credentials and environment access, prompt injection, file-scope violations, obfuscation, remote download-and-execute, supply-chain risks, and capability mismatches. Each finding includes a rule, severity, explanation, repair advice, file path, line range, and source snippet. The score is deterministic for the same snapshot and rules. A clean result means no enabled rule matched; it is not proof of safety.
2. **Dynamic review (optional, off by default).** The UI requires an explicit selection and a second confirmation. Scripts run only in a disposable, constrained Docker environment with network access disabled. If Docker or the pinned runner is unavailable, the stage reports that no execution took place. There is no host execution fallback. The report distinguishes a blocked network attempt from a successful transfer and shows collector limits.
3. **LLM review (optional).** When enabled and configured, SkillGuard sends the imported content to the configured OpenAI-compatible endpoint. The model gets no tools. Its statements enter the shared findings list only when evidence quotes can be matched to the source. It cannot remove or lower static findings. Without an API key, the audit continues as a static-only audit and the UI marks the LLM stage as skipped.

## Local data and privacy

SQLite stores imported snapshots, enable state, audit reports, findings, and ordered events across restarts. The report is tied to the SHA-256 hash of the content that was audited. The default server listens on 127.0.0.1. Keep the process on a trusted machine: imported Skills are untrusted, and anyone with access to the local account can access its data.

Optional provider settings are read by the server process from the environment:

| Variable | Purpose | Default |
| --- | --- | --- |
| SKILLGUARD_API_KEY | Authorization for the optional compatible LLM endpoint | unset; LLM review is skipped |
| SKILLGUARD_BASE_URL | OpenAI-compatible API base URL | provider client default |
| SKILLGUARD_MODEL | Model identifier | gpt-6.1-sol |

Keys are not placed in the web page, database, exported reports, or application logs. LLM review transmits Skill content to the endpoint you configured; enable it only when that transfer is acceptable. Never put a credential in a Skill fixture or prompt.

## Simulated examples

Built-in examples are loaded using the same import and audit path as user Skills. The Writing Helper is a safe example. Prompt Override Simulation and Credential and Egress Simulation contain suspicious phrases for static rule demonstrations, but their executable scripts only print constant text. They do not read files or credentials, change files, run destructive commands, resolve domains, or send network requests. The reserved example.invalid domain appears only in inert sample text. See [docs/fixtures.md](docs/fixtures.md).

## Architecture

The local FastAPI service owns the versioned HTTP API, import checks, audit orchestration, server-sent event timeline, and report downloads. Typed Python modules implement parsing, registered static rules, scoring, and reports. A SQLite layer persists the snapshot and event stream. Optional dynamic execution uses a fail-closed Docker runner. Optional LLM review validates structured output and matches its evidence against source files. The React, TypeScript, and Vite workbench consumes only the local API; the built bundle is served by the Python app.

The score uses fixed points per unique finding fingerprint: critical 40, high 25, medium 12, low 5, and info 1, capped at 100. Levels are clear at 0, low at 1–19, moderate at 20–39, high at 40–69, and critical at 70–100. Incomplete coverage is reported explicitly rather than silently treated as clean. The score version and audited content hash are included in reports.

## Roadmap

- Broaden rule coverage with reviewed, test-backed rules and measure benign counterexamples.
- Improve package-format and language coverage while preserving source provenance.
- Explore screening/filtering rules as a separately reviewed future research direction. They are not part of the current audit pipeline.
- Add optional richer runtime collectors only when their safety boundaries and blind spots can be shown clearly.

## Development and contribution

See [docs/plan.md](docs/plan.md) for the API, report, event, scoring, design-token, and safety contracts. Changes to static rules should include both a positive example and a benign counterexample. Dynamic runner work must preserve the no-host-fallback guarantee. Do not modify workflow files in .github as part of this rebuild.

