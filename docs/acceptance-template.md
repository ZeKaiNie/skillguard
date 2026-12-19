# Release acceptance report

Copy this file for each release candidate. Replace every bracketed field with
observed values, attach command output or report artifacts, and remove checks that
were not run. Do not mark an optional stage as passed because it was unavailable.

## Candidate and environment

- Date and time (UTC): [YYYY-MM-DD HH:MM]
- Branch and commit: [branch, full SHA]
- Reviewer(s): [names/roles; identify reviewers who did not author the reviewed code]
- Operating system and architecture: [name, version, architecture]
- Python / uv: [versions]
- Node.js / npm: [versions, or not used]
- Data directory: [temporary path or redacted location]
- Optional service configuration: [none / mock endpoint / provider; never include credentials]

## Change under review

[Describe the behavior that changed and its user-visible effect.]

## Deterministic scoring and findings

- Score version reported by the audit: [skillguard-score-v2]
- Formula/version behavior verified against: [test names, fixtures, or report IDs]
- Score-v2 formula: [deduplicate by finding fingerprint; 40/30/12/5/1 points for critical/high/medium/low/info; cap each rule's total contribution at 40; sum and clamp at 100]
- Example inputs and results: [unique findings, per-rule aggregation, score, level]
- Duplicate-fingerprint behavior: [observed result]
- Coverage-incomplete behavior: [observed report status, score, level, verdict]
- Context severity behavior: [reference Markdown / examples fenced code / SKILL.md / other file cases]
- Credential and path cases checked: [secret source, ordinary environment names, traversal, allowed workspace output]
- Evidence review: [confirm path, line, excerpt, severity, and remediation match the source]

## Dynamic backend matrix

Record the result for every backend available in the release environment. For an
unavailable backend, include the reported reason and evidence that no host fallback
occurred. Keep each backend run explicitly consented and use harmless fixtures.

| Environment | Backend selected/reported | Prerequisites | Result and collector status | Evidence / limitation |
| --- | --- | --- | --- | --- |
| Linux with Docker | [docker / bwrap / unavailable] | [Docker daemon and runner image] | [complete / partial / unavailable] | [audit ID, trace summary] |
| Linux with bubblewrap only | [bwrap / unavailable] | [bwrap, strace, required interpreters, namespace support; `/proc` mount is not required] | [complete / partial / unavailable] | [audit ID, trace summary; note shared host kernel] |
| Windows with Docker Desktop | [docker / unavailable] | [Docker Desktop daemon and runner image] | [complete / partial / unavailable] | [audit ID, trace summary] |
| macOS with Docker Desktop | [docker / unavailable] | [Docker Desktop daemon and runner image] | [complete / partial / unavailable] | [audit ID, trace summary] |
| No supported backend | [unavailable] | [none] | [unavailable] | [confirm no payload ran on host] |

## Functional and release checks

| Check | Command or procedure | Result | Evidence / artifact |
| --- | --- | --- | --- |
| Python suite | [command] | [pass/fail and count] | [log path] |
| API and end-to-end flows | [command] | [pass/fail and count] | [log path] |
| Frontend production build | [command] | [pass/fail] | [log path] |
| Local startup and health | [procedure] | [pass/fail] | [health response, no secrets] |
| Import, audit, SSE replay, report, exports | [procedure] | [pass/fail] | [audit ID and artifacts] |
| Restart and persistence | [procedure] | [pass/fail] | [before/after record IDs] |
| Dynamic consent and unavailable path | [procedure] | [pass/fail] | [audit ID and observed backend status] |
| LLM fallback or mocked fusion | [procedure] | [pass/fail/not configured] | [sanitized output] |

## Findings and limitations

- Release blockers: [none, or each issue with severity, reproduction, owner, disposition]
- False positives / missed cases: [examples, evidence, and known impact]
- Incomplete coverage or unavailable backends: [scope and report behavior]
- Known limitations accepted for this candidate: [list]
- Follow-up work: [owner and issue/reference]

## Acceptance decision

- Decision: [accepted / rejected / conditional]
- Conditions: [none, or concrete conditions]
- Reviewer: [name]
- Date: [YYYY-MM-DD]
