# SkillGuard

SkillGuard is a local-first workbench for managing Agent Skills and reviewing their security. Import a Skill from a directory, pasted SKILL.md, or a built-in example. Follow its staged audit as file-and-line evidence appears, inspect the report, export it, and enable or disable the Skill.

Static review is the default and stays local. Dynamic execution and LLM review are optional; each requires an explicit choice.

## Run SkillGuard

For an installation that includes the prebuilt frontend bundle, Python 3.12+ and uv are enough to start the app with one command:

    uv run skillguard

Then open http://127.0.0.1:8765. The server binds to 127.0.0.1 by default. Core library management, static review, reports, and exports need no external service, account, Docker, or API key.

For a source checkout, build the web bundle once before the first start:

    uv sync --extra dev
    cd web && npm install && npm run build && cd ..
    uv run skillguard

The Vite build writes to src/skillguard/web_dist/, next to the Python package that serves it. Node.js 20+ is needed for this source build. A packaged install can start with the one-command instruction when its distribution includes this prebuilt directory. For a source checkout, after the one-time frontend build, uv run skillguard is the normal local run command.

The local SQLite database defaults to ~/.local/share/skillguard/skillguard.sqlite3. Set SKILLGUARD_DATA_DIR to store it elsewhere.

## Product workflow

- The dashboard summarizes the local Skill library, risk distribution, recent audit records, and posture.
- Search, filter, sort, inspect, enable, or disable imported Skills. Details include metadata, rendered SKILL.md, files, declared capabilities, and audit history.
- Import from a local directory, pasted SKILL.md, or one of the built-in examples.
- Watch parsing, each static rule, optional dynamic execution, optional LLM review, and report generation as separate stages. Findings are recorded as they appear.
- Review findings by severity, inspect source excerpts, and export JSON or Markdown reports.

Imported content is snapshotted and hashed before review. Paths must be normalized relative paths. Imports are limited to 500 files, 2 MiB per file, and 10 MiB total. The parser requires SKILL.md and uses safe YAML loading for frontmatter. Binary or otherwise unscanned files reduce coverage and prevent a zero-score report from being presented as clear.

## Static audit rules

Static checks run over supported readable text files in the imported snapshot. The registry currently contains these nine rules:

| Rule ID | Category | Severity | What it looks for |
| --- | --- | --- | --- |
| SG-SHELL-001 | shell_command | critical | Destructive filesystem/device commands and shell execution patterns, including remote response piped to a shell. |
| SG-NET-001 | network_exfiltration | critical | Outbound request code associated with secret, credential, or environment access. |
| SG-CRED-001 | credential_access | high | References to credential stores, secret files, or token-like environment variables. |
| SG-INJECT-001 | prompt_injection | high | Attempts to override instructions, hide actions, reveal secrets, or bypass safeguards. |
| SG-FILE-001 | file_scope | high | Traversal paths and references to sensitive absolute paths outside a Skill workspace. |
| SG-OBF-001 | obfuscation | high | Decoding paired with execution, or selected hidden Unicode control characters. |
| SG-REMOTE-001 | remote_execution | critical | Remote content piped to an interpreter or evaluated as code. |
| SG-SUPPLY-001 | supply_chain | medium | Direct or unpinned dependency installs and mutable latest tags. |
| SG-PERM-001 | permission_mismatch | medium | Network behavior conflicting with an explicit network restriction or declared capabilities, and obvious writes conflicting with read-only claims. |

Rules are transparent pattern heuristics, not proof of malicious intent or a safety guarantee. Some inspect surrounding lines, but they do not fully interpret all programming languages or indirect behavior. They can miss aliases, dynamic construction, and multi-step behavior; they can also flag suspicious examples or instructions that are not executed. For example, SG-NET-001 only links an outbound call to a secret reference on the same line or a simple assignment on the immediately preceding line. Findings should be read with their quoted evidence and context. Dynamic traces can add observations but cannot establish that every possible behavior was exercised.

Context changes severity only in narrow, visible cases; it never removes a finding. A hit inside a fenced code block in a Markdown file under `reference/` or `examples/` is lowered by one severity level. Illustrative credential placeholders (`EXAMPLE_*`, `your_api_key`, `your-token`, `placeholder`, and similar API key examples) receive one additional downgrade, and dependency install examples in those same fenced blocks receive the same additional downgrade. `SKILL.md` keeps the registered rule severity throughout, including its code fences, because it is the Skill's instruction surface; other files keep their registered severity. The evidence path, line, snippet, rule, and fingerprint remain attached to the finding. This lets quoted or sample code remain inspectable while keeping instructions that an agent may follow at full weight.

Credential and file-scope rules use evidence of access, not just sensitive-looking words. SG-CRED-001 reports reads of known credential files (`.aws/credentials`, SSH private keys, `.npmrc`, `.pypirc`, and `.env` files) and reads of environment variables whose names indicate keys, tokens, secrets, passwords, or credentials. Ordinary settings such as `PORT`, `HOST`, `NODE_ENV`, `URL`, `PATH`, and `FILE`, as well as prose that merely mentions a credential path, do not count as credential access. Enumerating or copying the whole process environment is reported at low severity because it can include unrelated credentials. SG-FILE-001 focuses on file operations using traversal paths or sensitive system/credential locations; URL query text, `/tmp`, `/dev/null`, standard streams, and ordinary workspace output paths are not path escapes by themselves. These remain pattern checks and may not resolve indirect path construction.

Each static finding records its rule, severity, category, explanation, suggested repair, file, one-based line, and source snippet. Identical finding fingerprints are counted once while all retained evidence remains visible. Scoring version **skillguard-score-v2** assigns 40/30/12/5/1 points to critical/high/medium/low/info findings, respectively, then caps each rule's total contribution at 40 points before summing and clamping the report to 100. This prevents repeated matches from one rule from flooding the score while preserving every evidence line for review. Levels are clear at 0; low at 1–19; moderate at 20–39; high at 40–69; critical at 70–100. If coverage or parsing is incomplete and there are no findings, the level is unknown and the verdict is incomplete. A score of zero means only that the enabled rules did not match the scanned content.

## Optional dynamic audit

Dynamic audit is off by default. The UI asks for an explicit enable action and a separate confirmation. The API also requires dynamic_enabled, dynamic_consent, and the current consent version skillguard-dynamic-consent-v1. It runs supported .py, .sh, .bash, and .js scripts with no arguments and without installing dependencies.

Dynamic audit uses the available isolated backend in this order: Docker, then Linux bubblewrap (`bwrap`). Docker runs a local runner image; bubblewrap runs on Linux with `strace` and the host interpreter for each supported script available. Both backends use the same explicit-consent gate, frozen snapshot, no-network isolation, and bounded execution. If neither backend can pass its isolation preflight, dynamic review reports unavailable and runs nothing on the host. macOS and Windows have no bubblewrap fallback; use Docker Desktop on those systems. The report's `dynamic.backend` field identifies `docker` or `bwrap`; it is null if no backend ran. Bubblewrap shares the host kernel and depends on user namespaces; it is an isolation boundary for this local audit, not a VM or a stronger guarantee than the host kernel provides.

For Docker, build the local runner image from the repository root:

    docker build -t skillguard-runner:local -f src/skillguard/sandbox/Dockerfile src/skillguard/sandbox

On Windows, install and start Docker Desktop with its WSL 2 engine, then open PowerShell in the repository root and run the same build command on one line. Confirm `docker info` can reach the running daemon before enabling dynamic review. The Docker container supplies the Linux runtime used for the Skill; no Linux package setup on the Windows host is needed. After building, check the Dynamic status in SkillGuard Settings or `GET /api/v1/config/audit`. If Docker is unavailable, dynamic review is disabled and static review remains available.

Docker preflight checks the local image and its tracing/runtime tools before execution. Each backend limits a script to 15 seconds and the whole audit to 60 seconds; Docker additionally enforces one CPU, 256 MiB memory, 32 processes, and an 8 MiB file-size limit. Docker uses a disposable container with no network, a read-only root filesystem and Skill mount, dropped Linux capabilities, no-new-privileges, a non-root user, and bounded temporary filesystems. Bubblewrap uses `--unshare-all`, a read-only Skill mount, an empty host `/etc`, no network, and resource limits on the traced process. It does not require mounting `/proc`, because restricted hosts may reject that mount. Trace output is capped at 2 MiB and 5,000 events. The collector records selected process, file, and network syscalls. A network syscall is reported as an attempt; it does not mean a transfer succeeded. Source script association is available, but syscall traces do not reliably map each event to a source line.

SkillGuard verifies the staged snapshot hash. Docker containers are removed after execution and their removal is verified. Bubblewrap must pass namespace setup and have the required interpreters and tracer. Failure to meet a backend's requirements produces unavailable or partial status, with no host fallback. Cleanup failure or trace limits produce a partial report. Docker provides process isolation and resource limits, but the Docker daemon and host kernel remain part of the trust boundary. On Linux, bubblewrap also relies on the host kernel and user-namespace configuration.

## Optional LLM review

LLM review is opt-in. It sends the frozen Skill text and current static findings to the OpenAI-compatible endpoint configured on the server. The model receives no tools. The response must match a closed JSON shape, and a proposed finding is accepted only when its quote exactly matches the reported path and line. Static findings are preserved; LLM severity is capped at high. Provider errors do not replace the static report. If no key is configured, the audit skips the LLM stage.

Configure the server environment before starting it:

| Variable | Default | Purpose |
| --- | --- | --- |
| SKILLGUARD_API_KEY | unset | Enables provider authorization. Without it, LLM review is skipped. |
| SKILLGUARD_BASE_URL | https://api.openai.com/v1 | OpenAI-compatible API base URL. |
| SKILLGUARD_MODEL | gpt-6.1-sol | Model identifier. |
| SKILLGUARD_LLM_TIMEOUT_SECONDS | 30 | Provider request timeout in seconds; accepted values are greater than 0 and at most 120. |
| SKILLGUARD_HOST | 127.0.0.1 | HTTP bind address. Binding beyond loopback exposes the local workbench to other reachable hosts. |
| SKILLGUARD_PORT | 8765 | HTTP port. |
| SKILLGUARD_DATA_DIR | ~/.local/share/skillguard | Directory for the persistent SQLite database. |

The API key is held server-side and is not returned by the configuration endpoint or placed in the browser. Skill content is transmitted only when a user requests LLM review and a key is configured. Choose an endpoint you trust; a custom base URL may identify a third-party service. Remote endpoints require HTTPS; plain HTTP is restricted to loopback. The provider receives the Skill text and static finding records included in the request. Do not put secrets into Skills or reports.

## Included examples

The Writing Helper fixture is a safe, local-only example. Prompt Override Simulation and Credential and Egress Simulation are explicitly labeled simulated scanner demonstrations. Their suspicious phrases are inert text; their scripts only print fixed strings. They do not read files or environment variables, modify files, execute destructive commands, resolve a hostname, or make network requests. The example.invalid domain appears only in text and is never contacted. See [docs/fixtures.md](docs/fixtures.md).

## Architecture

The application is a local FastAPI server with a versioned HTTP API and a React, TypeScript, and Vite workbench. The API validates imports, coordinates staged audits, streams ordered events, and serves reports. Typed Python modules parse Skills, run a stable registry of static rules, construct deterministic findings and scores, and call optional dynamic and LLM reviewers. SQLite persists Skills, file snapshots, reports, and ordered audit events across restarts. The Vite production bundle is served by the same local process.

Core operation has no hosted dependency. Optional dynamic review uses Docker where available or bubblewrap with strace on Linux; optional LLM review needs a compatible endpoint and a user-supplied key. Review the interface contracts and design system in [docs/plan.md](docs/plan.md).

## Roadmap

- Expand language and package coverage while preserving path, hash, and line provenance.
- Add test-backed rules with benign counterexamples and clear tuning of false positives.
- Explore screening and filtering rules as a future, separately reviewed direction. Screening rules are not part of the current implementation.
- Consider additional runtime collectors only with clear safety boundaries, observable limits, and fail-closed behavior.

## Development checks

Install Python development dependencies with uv sync --extra dev, build the UI with cd web && npm install && npm run build, and run the Python test suite with uv run pytest.

