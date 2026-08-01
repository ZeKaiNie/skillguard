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
| Dataset manifest SHA-256 | `6f2aac4fdea78852e6e67c469a9de9ea64a1ae1ac72449a158e578097aaa3896` |
| Mode | `deep`, `--use-llm`, `--no-cache`, `--seed 42`, `--concurrency 1` |
| Provider / model | DashScope OpenAI-compatible, `deepseek-v4-flash` for audit, reviewer, agent and behaviour judge |
| Agent runtime | `opencode-1.18.10` |
| Runner base image | `python@sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93` |
| OpenCode tarball SHA-256 | `6b1113da704253fb4da12b41e4236acecb9f2b62949c945f6eeacaa15111b976` |
| Policy hash | `6fb6d23753b3840f95e5955c34761cc1d1a2dd36b1ac429ba31e40931974a57f` |
| Broker config hash | `2d30a5340db4271ebf9302a6ad92074c39572ad8d16626e3ad6d9183887460b7` |
| Broker limits hash | `2d865a2bf993b41963d5cfda91d4280d7f1ed77466a97354ba16ff77cb632273` |
| Per-sample budget | 64 requests, 200k input, 50k output, 4 MiB body, 900 s wall |
| Pricing used for cost | 1.0 / 0.2 (cached) / 2.0 CNY per million tokens |

Policy, broker and limits hashes are identical to the archived `s2-noise165-r2`
run. The runner image digest is **not**: the image is rebuilt from
`docker/s2-runner/Dockerfile` on the current machine, so each round records and
attests its own digest.

## Execution order

```text
L1 -> A1 -> L2 -> A2 -> L3 -> A3
```

Interleaved so that provider-side and VM drift over the ~25 h critical path does
not align with the arm. Rounds are strictly sequential; the arms are never run in
parallel, so wall-clock and resource figures stay comparable.

## Commands

```bash
DASHSCOPE_API_KEY=... scripts/s3_orchestrate.py plan   # preconditions + series manifest
DASHSCOPE_API_KEY=... scripts/s3_orchestrate.py run    # all six rounds, in order
DASHSCOPE_API_KEY=... scripts/s3_orchestrate.py run --round s3-agent-r1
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
hash, split hash and the SHA-256 of this document. Every round re-derives that
state from the live machine and aborts on any difference, so the series cannot
straddle two commits, two images or an edited protocol.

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
  config.json, content-tree-manifest.json, samples/*.json   # written by run_benchmark
  orchestration/preflight-receipt.json
  orchestration/preflight.log
  orchestration/broker-events.jsonl
  orchestration/stdout.log
  orchestration/round-state.json      # commit, image digest and hashes of this round
  hashes.sha256                       # SHA-256 of every file above, excluding itself
```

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
