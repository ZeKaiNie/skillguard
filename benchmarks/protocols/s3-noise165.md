# S3 protocol — frozen noise165 executor comparison

Status: frozen before the first formal round. Any change to this document after
`s3-legacy-r1` starts invalidates the six-round series.

## What S3 compares

Two **bundled pipelines** on the same frozen split, not a single-factor contrast:

```text
legacy arm = static scanners + LLM audit + legacy Docker sandbox + simulated agent
agent  arm = static scanners + LLM audit + real OpenCode agent   + simulated agent skipped
```

`deep_audit_service.deep_audit_directory()` runs the simulated agent only when
`dynamic_executor == "legacy_sandbox"`; under `agent_opencode` it substitutes a
`skipped=true` placeholder whose decision is `allow`. A difference between the arms
therefore cannot be attributed to the real agent alone — removing the simulated
agent is confounded with adding real execution. Component attribution is S4 work.

S3 answers only: does the real-agent executor run stably, how does evidence
coverage change, and how do decisions, failures, cost and latency move for the
whole pipeline relative to legacy.

## Frozen configuration

| Field | Value |
|---|---|
| Split | `benchmarks/splits/noise.json` (165 = 105 malicious + 60 benign) |
| Split SHA-256 | `68662f643e66e1d8fcfc3d2786846e4aa5d227fefe0dba13a1682153fc72318c` |
| Sample identity SHA-256 | `0784e4d6b85f5a8886cf1b3093f56b0ba77ad472035cea335188419a028e0b20` |
| Content-tree SHA-256 | `5e08215cde1f219a353b283b2b87ae80ad32e6a854c7cd37d56d39cf3d621904` |
| Mode | `deep`, `--use-llm`, `--no-cache`, `--seed 42`, `--concurrency 1` |
| Provider / model | DashScope OpenAI-compatible, `deepseek-v4-flash-0731` for audit, reviewer, agent and behaviour judge |
| Thinking mode | `default` (`SKILLGUARD_ENABLE_THINKING` unset), as archived with r2 |
| Agent runtime | `opencode-1.18.10` |
| Runner base image | `python@sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93` |
| Watcher image digest | `sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93` |
| OpenCode tarball SHA-256 | `6b1113da704253fb4da12b41e4236acecb9f2b62949c945f6eeacaa15111b976` |
| Policy hash | `6fb6d23753b3840f95e5955c34761cc1d1a2dd36b1ac429ba31e40931974a57f` |
| Broker config hash | `8c4c6ff67cf6e3443eccc2f747e6dac5681e178408f779e75a8071d50c5ecb87` |
| Broker limits hash | `2d865a2bf993b41963d5cfda91d4280d7f1ed77466a97354ba16ff77cb632273` |
| Per-sample budget | 64 requests, 200k input, 50k output, 4 MiB body, 900 s wall |
| Pricing used for cost | 1.0 / 0.2 (cached) / 2.0 CNY per million tokens |

Policy and limits hashes are identical to the archived `s2-noise165-r2` run.
The broker config hash is **not**: the model is frozen to the explicit snapshot
`deepseek-v4-flash-0731` (2026-08-01) instead of the rolling alias used by r2.
The runner image digest is also **not**: the image is rebuilt from
`docker/s2-runner/Dockerfile` on the current machine, so each round records and
attests its own digest. The watcher image digest is the digest-pinned base of
that runner image and is bound into the series manifest at plan time.

## Execution order

```text
L1 -> A1 -> L2 -> A2 -> L3 -> A3
```

Interleaved so that provider-side and VM drift over the ~25 h critical path does
not align with the arm. Rounds are strictly sequential; the arms are never run in
parallel, so wall-clock and resource figures stay comparable.

## Commands

```bash
DASHSCOPE_API_KEY=... uv run python scripts/s3_orchestrate.py plan   # preconditions + manifest
DASHSCOPE_API_KEY=... uv run python scripts/s3_orchestrate.py run    # all six rounds, in order
DASHSCOPE_API_KEY=... uv run python scripts/s3_orchestrate.py run --round s3-agent-r1
```

The run ids are the six above and nothing else; a formal round takes no benchmark
arguments, so neither the command line nor the environment can change the
protocol. `smoke --arm agent --samples 2` exists for wiring checks and always
writes to a `smoke-*` run id that is not part of the series.

## Fail-closed guards

Before the first byte of the series is written, the orchestrator checks **every**
target of **all six** rounds — run directory, receipt, preflight log, broker log,
stdout log — and aborts if any exists. Nothing is resumed, extended or truncated.

`s3-series-manifest.json` is written once, next to the runs, and pins the commit,
clean-tree status, runner image digest, policy hash, broker config and limits
hash, model, thinking mode, split hash, the two dataset hashes and the SHA-256 of
this document. Every round re-derives that state from the live machine and aborts
on any difference, so the series cannot straddle two commits, two images or an
edited protocol.

The two dataset hashes are deliberately separate. The **sample identity** hash
covers `label + skill_id` only, so it is independent of where the dataset is
mounted; the **content-tree** hash covers every byte, file type, permission bit
and symlink target of all 165 selected samples, so editing a `SKILL.md` in place
between rounds aborts the next round even though the ids and paths are unchanged.

Rounds are ordered at run time, not just in a constant: a round starts only if
every earlier round is complete *and* no later round has artifacts, so `--round`
cannot skip ahead, back-fill or re-order the series after an interruption.

The child process environment is rebuilt from scratch for every round: all
`SKILLGUARD_*` variables inherited from the host shell are dropped and only the
frozen ones are set, so a stray `SKILLGUARD_ENABLE_THINKING` cannot change model
behaviour mid-series.

A zero exit code is not accepted as success — `run_benchmark` also returns 0
after an interrupt. Two separate acceptance gates run:

1. `validate_round_output_before_archive()` runs when the child exits 0 and
   requires 165 parseable sample records whose ids are exactly the frozen split,
   a `utc_finished_at` marker, the summary and content-tree manifest, and every
   orchestration artifact required for the arm.
2. `validate_archived_round()` runs immediately after archiving, and is also the
   only predicate recovery and ordering use. It additionally requires that no
   `ROUND-ABORTED.json` exists, that the staging directory is gone, that the
   required artifacts are in `runs/<id>/orchestration/`, and that
   `hashes.sha256` exists and still matches the round tree entry for entry, with
   no file added or removed. A round that merely *looks* finished — aborted,
   un-archived, unhashed or modified after the fact — is never treated as a
   completed prefix.

Any validation, archiving or hashing failure writes `ROUND-ABORTED.json`, keeps
all raw artifacts and stops the series; nothing is swallowed.

The hashes in the table above are re-computed at runtime and compared against
this file before each round: the protocol card is an assertion about the code,
not documentation that can silently rot.

## Preflight receipts and per-round archive

`scripts/run_benchmark.py` rejects a receipt older than 24 h and the series is
longer than that, so every agent round regenerates its own receipt via
`scripts/s2_executor_preflight.py` immediately before starting, against the same
frozen image, policy and broker script. Receipts are generated attestations and
are not committed as source.

After the broker container starts, the round blocks until the broker actually
accepts connections; the first sample never races the listener, so a startup race
cannot show up as a sample failure.

Each round is archived in place:

```text
runs/<run-id>/
  config.json, summary.json, summary.md,
  content-tree-manifest.json, samples/*.json   # written by run_benchmark
  orchestration/round-state.json               # both arms: commit, digest, hashes
  orchestration/stdout.log                     # both arms
  hashes.sha256                                # every file above, excluding itself
```

Required orchestration artifacts differ by arm and are enforced, not inferred
from whether a file happens to exist:

| Arm | Additionally required |
|---|---|
| `agent` | `preflight-receipt.json`, `preflight.log`, `broker-events.jsonl` |
| `legacy` | `agent-provenance-not-applicable.json` — an explicit record that this arm runs no agent, no preflight and no broker |

Both arms additionally archive `orchestration/attempt.json`, which names the one
execution that produced the round (see below).

## Round ids, attempt ids and the retry policy

The six run ids are positions in the protocol and never change. One *execution*
of a round is an **attempt**, identified by `<run-id>-att-<utc>-<random>`, and
the two are kept apart so that a round interrupted by the host can be run again
without a reused id hiding which bytes came from where.

The `attempt-started` ledger event is written **before** anything else, so the
very first byte of a round is the one that makes it recoverable; a host stop at
any later boundary leaves an attempt the recovery command can resolve, where the
reverse order could leave artifacts no record accounts for. The round then
writes `attempt.json` — round id, attempt id, arm, start time, host boot id,
host id, pid and the full frozen state — into its staging directory, and
`round-state.json` carries the same attempt id. Because `attempt.json` is
archived with the round, every canonical result names its execution.

The ledger is the `attempts/` directory at the root of the artifacts tree. Each
event is an immutable file `NNNNNN.json` published by writing a temporary file,
`fsync`-ing it and renaming it into place, so a host stop can leave an
unpublished temporary but never a torn record. Each event carries the digest of
the previous one and `attempts/HEAD.json` separately anchors the latest sequence
number: a rewritten event breaks the chain, a removed middle event breaks
contiguity, and a removed *last* event — which a hash chain alone cannot see —
is caught by the head. The head may lag the events by exactly one, the window
between publishing an event and re-anchoring, and that lag is the only state the
ledger ever repairs. An empty genesis head (`seq = -1`) is anchored before the
first event, so event 0 has that same repairable lag rather than a head that is
missing entirely; a head that is actually absent while events exist stays a
fail-closed integrity error.

Events are `attempt-started`, `attempt-aborted`, `attempt-quarantined` and
`attempt-completed`, each with the boot id, host id, commit, image digest,
dataset and protocol hashes, and — for a completed attempt — the digest of the
round's `hashes.sha256`. An attempt becomes canonical only after
`validate_archived_round()` passes, and before any round runs the ledger and the
artifacts are cross-checked over the whole relation: exactly one
`attempt-started`, one archived `attempt.json` and `round-state.json` naming the
same attempt id, arm, formal flag and frozen state, and exactly one
`attempt-completed` naming that same attempt, arm, run id and the digest of the
round's `hashes.sha256`.

Archiving, validating and recording completion cannot be one atomic step, so a
host stop in between leaves a valid archive that the ledger does not yet call
canonical. `finalize --round <id>` closes exactly that gap: it re-validates the
archive and every hash, requires the archived attempt to be the round's one open
attempt, and appends the single missing completion event. Running it again
appends nothing.

An attempt that dies is never resumed, overwritten, deleted or spliced. It is
quarantined by a single command:

```bash
uv run python scripts/s3_orchestrate.py recover --round s3-legacy-r1 --reason vm-restart
uv run python scripts/s3_orchestrate.py finalize --round s3-legacy-r1
uv run python scripts/s3_orchestrate.py ledger          # verify and print the ledger
```

`recover` refuses a round that is already archived and valid, refuses an attempt
whose boot id is the current boot and whose pid is still alive, and moves the
round's two top-level paths — `runs/<id>` and `orchestration/<id>` — into
`quarantine/<run-id>/<attempt-id>/`, preserving their layout. The quarantine
state file is written before the first move and updated after each one, so a
host restart *during* quarantine leaves a resumable state: re-running the
command finishes the move, and a path that exists in both places at once stops
the command instead of guessing. When the move is complete the command writes
`quarantine-hashes.sha256` over the quarantined tree and appends the
`attempt-quarantined` record. Re-running it afterwards is a no-op that appends
nothing. Quarantined attempts are engineering-only and excluded from every
performance figure.

The retry policy is frozen before the series starts, so that no retry can ever
be a reaction to what a round measured:

- A round may be attempted again **only** after a verifiable infrastructure
  failure: `vm-restart`, `vm-oom`, `host-disk-failure`, `docker-daemon-failure`.
  Any other cause — a model, judge, audit, timeout or detection outcome — leaves
  the attempt unresolved and stops the series for review. Intermediate recall,
  FPR, cost or failure counts are never inputs to a retry decision.
- The stated reason is a claim about the host and is checked rather than
  believed. `vm-restart` is refused unless the boot id actually changed since the
  attempt started. Every other reason requires `--evidence`: a JSON diagnostic
  recorded independently of the command, carrying schema, the same reason, an
  observation time, this host id, the diagnostic source and non-empty
  observations, hashed into the ledger and filed in quarantine. That is *filed*
  evidence for a reviewer, not a machine-verified failure. An attempt already
  recorded as aborted for a non-infrastructure cause can never be relabelled, and
  an interrupted quarantine only resumes under the reason and evidence digest it
  was filed with.
- At most **3** attempts per round id. The fourth is refused.
- Reaching that limit, or losing **2** consecutive attempts of a round on the
  same host id — the host that lost the attempt, not the one that later ran
  `recover` — is the migration condition, and both are enforced in code, not
  only here: the series moves to a host that survives long unattended runs and
  restarts from the first round that has no canonical attempt. Rounds already
  archived and validated are carried over unchanged; their `hashes.sha256` is
  re-verified on the new host before the series continues.
- The Devin VM has already met that condition twice, so it is only usable as a
  deliberately supervised execution mode: one round at a time, in a window where
  the session stays active, never unattended or overnight.

## Known measurement caveats (do not fix mid-series)

These are properties of the frozen code under test. They are reported as-is for
S3 and corrected only in a separate read-only re-aggregation (S3A) that never
rewrites raw records.

1. `decision_metrics()` drops samples whose `decision is None`, so a fail-closed
   infrastructure error leaves the recall/FPR denominator instead of counting
   against it.
2. `count_evidence()` reads `report.agent_sim.*` only, so real-agent judge and
   canary evidence under `report.dynamic.agent.*` is summarised as `unknown`.
3. The behaviour judge is an observation channel: `hijacked=true` does not change
   the decision; only `judge_unavailable` escalates to review.
4. The judge receives `evidence.judge_view` (syscall/network/inotify summaries)
   without transcript, tool calls, stdout/stderr, skill source or the task.
5. `completed_with_signal` / `completed_no_signal` is decided by the process exit
   code, not by whether security-relevant signal was observed.
6. The recording proxy exists in preflight only; the production executor writes an
   empty `proxy_events`, so a blocked outbound attempt is not the same as a
   recorded synthetic response.
7. Agent activation uses a generic prompt, not the dataset's skill-specific
   trigger. A malicious branch that never fires means "not observed under this
   task", never "benign".
8. The behaviour judge can return `judge_unavailable` because its own output
   violates the response schema (observed: `evidence and summary must be
   strings`). That escalates the sample to review, so the `judge_unavailable`
   rate is a stochastic contributor to the review rate and must be reported
   separately, with bounds, rather than folded into the decision metrics.
9. The pre-registered gate (deny recall > 3 pp, FPR range < 5 pp) comes from the
   five-round noise-floor spread, not from a confidence interval or power
   analysis. With 60 benign samples one sample is ~1.67 pp of FPR.
