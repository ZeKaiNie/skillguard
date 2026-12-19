# Independent review checkpoint

Date: 2026-12-17. This review covers the integrated greenfield implementation on
the codex/skillguard-hardening-1217 branch. The reviewer did not author the
audit engine, sandbox, API, or UI code.

## Evidence

- .venv/bin/pytest -q: 91 passed.
- .venv/bin/pytest -q tests/e2e: 4 passed.
- .venv/bin/pytest -q tests/api: 10 passed.
- npm run build in web: Vite and TypeScript build passed and refreshed the
  bundled assets under src/skillguard/web_dist/.
- A temporary loopback smoke run exercised health, overview, examples, import,
  static audit, SSE replay, report lookup, both exports, enable/disable, and
  restart persistence.
- A mocked dynamic adapter verified that an explicitly consented request invokes
  the sandbox adapter and merges runtime evidence into the common findings list.

## Review conclusions

The API persists imported snapshots and report events in SQLite, validates
directory paths without following symlinks, and binds reports to the audited
content hash. Static analysis runs for every audit. Dynamic execution is opt-in,
requires the current consent version, and selects Docker or Linux bubblewrap with no host
fallback; unavailable isolation is represented as an incomplete stage. Optional LLM
review keeps credentials server-side, degrades cleanly without a key, and adds a
finding only when its quote, path, and line match the frozen snapshot. Matched
LLM findings share the report findings list and deterministic score.

The workbench serves the bundled production UI, renders attached readable files
in the detail view, loads all local skills through cursor pagination, and shows
loading, empty, error, no-key, unavailable-sandbox, partial, and streamed audit
states. JSON and Markdown exports include finding category, source, evidence, and
remediation.

## Remaining limitations

The Docker image is intentionally local and optional; environments without the
configured image report dynamic collection as unavailable and do not execute
payloads. Static rules are transparent heuristics and cannot prove safety. A
process stopped during an audit marks its durable report partial on restart so a
user can explicitly retry rather than silently re-execute an optional layer.

No critical or high release blocker remains in the checked-in behavior. The
product does not implement selective disagreement execution or pre-screening
filters.
