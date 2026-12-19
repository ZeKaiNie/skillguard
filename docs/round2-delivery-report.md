# SkillGuard round 2 delivery report

Date: 2026-12-19  
Branch: `codex/skillguard-round2-fp-1218`

This round reduced false positives in the deterministic audit and kept the evidence visible. The regression corpus was read from `~/workspace/projects/skillguard-regression-corpus`; no third party Skill content was copied into this repository.

## What changed

- SG-CRED-001 now requires a secret-shaped variable (KEY, TOKEN, SECRET, PASSWORD, CREDENTIAL and related forms) or a known credential store. Ordinary PORT, HOST, NODE_ENV, URL, PATH, *_FILE and *_DIR configuration is ignored.
- Whole environment copies or forwards remain visible as one low-severity finding with an explicit explanation. Partial environment maps are not treated as whole-environment forwarding.
- Known credential files include user-home paths such as `.npmrc`, `.pypirc`, `.env`, `.env.production`, `.aws/credentials`, and SSH key files.
- SG-FILE-001 keeps harmless temporary and device paths out of the report and retains evidence for sensitive absolute paths. A documented sibling output path is not treated as a read traversal finding.
- Markdown code in `reference/` and `examples/` is shown and downgraded one severity level. Clear placeholders receive one additional downgrade; real credential names such as `OPENAI_API_KEY` remain visible at medium or higher. `SKILL.md` keeps registered severity because it is the executable instruction surface.
- Score version `skillguard-score-v2` uses critical/high/medium/low/info weights 40/30/12/5/1. Findings are fingerprint-deduplicated and each rule's contribution is capped at 40 points before the report total is capped at 100. All evidence rows remain available for review.

## Six required real Skills

The first-round measurements and final HTTP server measurements are below.

| Skill | Before | Final score | Final level |
|---|---:|---:|---|
| pdf | 12 | 12 | low |
| webapp-testing | 25 | 0 | clear |
| mcp-builder | 100 | 22 | moderate |
| skill-creator | 100 | 10 | low |
| systematic-debugging | 100 | 0 | clear |
| brainstorming | 100 | 35 | moderate |

All six were imported from their local directories through a running FastAPI server at `127.0.0.1:8877`, audited through `POST /api/v1/audits`, and polled through `GET /api/v1/audits/{id}`. Every report returned `status=complete`; the unconfigured optional LLM stage reported `skipped_unconfigured`.

## Built-in examples

| Example | Score | Level | Findings |
|---|---:|---|---:|
| safe-writing-helper | 0 | clear | 0 |
| prompt-override-demo | 70 | critical | 3 |
| credential-egress-demo | 70 | critical | 3 |

The risky examples remain critical while the safe example remains zero, so the score change did not come from globally lowering severity.

## Expanded local regression pass

The 20-directory local pass produced these final scores: algorithmic-art 0, brainstorming 35, canvas-design 0 unknown because coverage is incomplete, claude-api 100 critical, community-auto-backup-restore 0, community-cloudflare-infra-worker 0, community-home-assistant-admin 0, community-smart-inbox-triage 0, community-universal-file-finder 0, doc-coauthoring 0, docx 5, frontend-design 0, mcp-builder 22, pdf 12, pptx 5, skill-creator 10, slack-gif-creator 12, systematic-debugging 0, webapp-testing 0, and xlsx 5. The real findings in claude-api remain critical because that Skill contains genuine network, execution, credential, and permission behavior; it was not suppressed for the sake of the score. canvas-design is reported as unknown because its import coverage is incomplete.

## Dynamic sandbox evidence

The dynamic runner selected Linux bubblewrap because Docker was unavailable. The real run used `bwrap --unshare-all`, read-only Skill mounting, an empty environment, bounded resources, a temporary trace mount, and strace collection; no audited script ran on the host.

- `prompt-override-demo`: bubblewrap, complete, executed=true, 15 trace events (process/file reads and exit status).
- Real `skill-creator` snapshot containing `SKILL.md` and `scripts/quick_validate.py`: bubblewrap, complete, executed=true, 142 trace events (process and file reads plus exit status).
- A separate local network probe ran inside the same backend: 92 events, including a socket creation and connect events with `connect: blocked_or_failed`. A network syscall is recorded as an attempt, never as proof that data was transferred.

The backend matrix remains Docker first, bubblewrap on Linux, and unavailable when neither passes preflight. Bubblewrap shares the host kernel and is not a VM. Consent requires `dynamic_enabled=true`, `dynamic_consent=true`, and the current `skillguard-dynamic-consent-v1` version.

## LLM review evidence

No provider key was present on this machine, so no external model call is claimed. The local OpenAI-compatible mock endpoint exercised request construction, closed-schema validation, exact path/line/snippet matching, static finding preservation, deduplication, severity capping, and transport or schema fallback. `tests/unit/llm` passed 23 tests and static findings were never replaced by an invalid mock response.

## Verification

- `uv run pytest -q`: **171 passed**, 28 FastAPI deprecation warnings.
- `cd web && npm run build`: **passed**, Vite transformed 1577 modules.
- Real HTTP smoke imported and audited six local regression Skills and all three built-in examples through the running server; health and audit configuration endpoints returned successfully and dynamic configuration reported bubblewrap.
- Agent Reach research was read-only. GitHub reads of Semgrep, Bandit, and CodeQL informed evidence-scoped rules and explicit coverage. X was unavailable because the browser closed, and Web search returned a rate limit; no claims were made from those failed channels.

This round changes only the SkillGuard repository. It does not modify `.github`, add filtering or disagreement-audit features, or copy private or third-party source text into the repository.
