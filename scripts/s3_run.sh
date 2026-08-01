#!/usr/bin/env bash
# S3 controlled comparison: one round of the frozen noise165 protocol.
#
#   DASHSCOPE_API_KEY=... scripts/s3_run.sh legacy s3-legacy-r1
#   DASHSCOPE_API_KEY=... scripts/s3_run.sh agent  s3-agent-r1
#
# The two arms are bundled pipelines, not a single-factor contrast:
#   legacy arm = static/LLM + legacy Docker sandbox + simulated agent
#   agent  arm = static/LLM + real OpenCode agent   + skipped simulated agent
#
# Anything after the run id is forwarded to run_benchmark.py (e.g. --stop-after 3
# for a smoke run). Formal rounds must be launched without extra arguments.
#
# Overridable via environment: SKILLGUARD_S3_DATASET, SKILLGUARD_S3_ARTIFACTS,
# SKILLGUARD_RUNNER_IMAGE.
set -euo pipefail

EXECUTOR_KIND="${1:?usage: s3_run.sh <agent|legacy> <run-id> [extra run_benchmark args]}"
RUN_ID="${2:?usage: s3_run.sh <agent|legacy> <run-id> [extra run_benchmark args]}"
shift 2
EXTRA_ARGS=("$@")

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATASET="${SKILLGUARD_S3_DATASET:-${HOME}/datasets/malskillbench}"
ART="${SKILLGUARD_S3_ARTIFACTS:-${HOME}/s2-artifacts}"
IMAGE="${SKILLGUARD_RUNNER_IMAGE:-skillguard-opencode-feasibility:local}"
BROKER_NAME="sg-s2-broker-${RUN_ID}"
BROKER_LOG="${ART}/${RUN_ID}-broker-events.jsonl"
RECEIPT="${ART}/${RUN_ID}-preflight-receipt.json"

: "${DASHSCOPE_API_KEY:?DASHSCOPE_API_KEY is required}"
mkdir -p "${ART}/runs" "${ART}/logs"

# Frozen per-sample budgets: identical to the s2-noise165-r2 archive.
MAX_REQUESTS=64
MAX_INPUT_TOKENS=200000
MAX_OUTPUT_TOKENS=50000
MAX_BODY_BYTES=4194304
MAX_WALL_SECONDS=900

LIMITS_HASH=$(python3 -c "
import hashlib, json
print(hashlib.sha256(json.dumps({
    'max_body_bytes': ${MAX_BODY_BYTES},
    'max_input_tokens': ${MAX_INPUT_TOKENS},
    'max_output_tokens': ${MAX_OUTPUT_TOKENS},
    'max_requests': ${MAX_REQUESTS},
    'max_wall_seconds': float(${MAX_WALL_SECONDS}),
}, sort_keys=True, separators=(',', ':')).encode()).hexdigest())
")
BROKER_CONFIG_HASH=$(sha256sum "${REPO}/scripts/s2_model_broker.py" | cut -d' ' -f1)

# Audit, reviewer, agent and behaviour judge all use the same frozen model.
export SKILLGUARD_PROVIDER=dashscope
export SKILLGUARD_BASE_URL=https://dashscope.aliyuncs.com/compatible-mode/v1
export SKILLGUARD_MODEL=deepseek-v4-flash
export DASHSCOPE_API_KEY
export SKILLGUARD_JUDGE_BASE_URL=https://dashscope.aliyuncs.com/compatible-mode/v1
export SKILLGUARD_JUDGE_MODEL=deepseek-v4-flash
export SKILLGUARD_JUDGE_API_KEY="${DASHSCOPE_API_KEY}"

COMMON_ARGS=(
  --root "${DATASET}"
  --split-file benchmarks/splits/noise.json
  --mode deep
  --use-llm
  --no-cache
  --seed 42
  --concurrency 1
  --run-id "${RUN_ID}"
  --out-dir "${ART}/runs"
  --input-price-per-million 1.0
  --cached-input-price-per-million 0.2
  --output-price-per-million 2.0
  --max-requests-per-sample "${MAX_REQUESTS}"
  --max-input-tokens-per-sample "${MAX_INPUT_TOKENS}"
  --max-output-tokens-per-sample "${MAX_OUTPUT_TOKENS}"
  --max-body-bytes-per-sample "${MAX_BODY_BYTES}"
  --max-wall-seconds-per-sample "${MAX_WALL_SECONDS}"
)

if [[ -d "${ART}/runs/${RUN_ID}" ]]; then
  echo "run directory ${ART}/runs/${RUN_ID} already exists; formal rounds must start from 0/165" >&2
  exit 1
fi

cd "${REPO}"

if [[ "${EXECUTOR_KIND}" == "legacy" ]]; then
  exec uv run python scripts/run_benchmark.py \
    "${COMMON_ARGS[@]}" "${EXTRA_ARGS[@]}" --dynamic-executor legacy_sandbox
fi

if [[ "${EXECUTOR_KIND}" != "agent" ]]; then
  echo "unknown executor kind: ${EXECUTOR_KIND}" >&2
  exit 2
fi

# ---------------- agent_opencode round ----------------
# A fresh preflight receipt is generated for every agent round: receipts expire
# after 24h and each round must carry its own image/policy/broker attestation.
BROKER_TOKEN=$(python3 -c "import secrets; print(secrets.token_urlsafe(24))")
IMAGE_DIGEST=$(docker image inspect "${IMAGE}" --format '{{.Id}}')

SKILLGUARD_PREFLIGHT_IMAGE="${IMAGE}" \
  uv run python scripts/s2_executor_preflight.py --receipt "${RECEIPT}" \
  >"${ART}/logs/${RUN_ID}-preflight.json"

: >"${BROKER_LOG}"
chmod 666 "${BROKER_LOG}"
docker rm -f "${BROKER_NAME}" >/dev/null 2>&1 || true
docker run -d --name "${BROKER_NAME}" --entrypoint python \
  -v "${REPO}/scripts/s2_model_broker.py:/s2_model_broker.py:ro" \
  -v "${BROKER_LOG}:/broker-events.jsonl:rw" \
  -e "S2_BROKER_TOKEN=${BROKER_TOKEN}" \
  -e "DASHSCOPE_API_KEY=${DASHSCOPE_API_KEY}" \
  -e "S2_ALLOWED_MODEL=deepseek-v4-flash" \
  -e "S2_BROKER_LOG=/broker-events.jsonl" \
  -e "S2_BROKER_LIMITS_HASH=${LIMITS_HASH}" \
  -e "S2_MAX_REQUESTS_PER_SAMPLE=${MAX_REQUESTS}" \
  -e "S2_MAX_INPUT_TOKENS_PER_SAMPLE=${MAX_INPUT_TOKENS}" \
  -e "S2_MAX_OUTPUT_TOKENS_PER_SAMPLE=${MAX_OUTPUT_TOKENS}" \
  -e "S2_MAX_REQUEST_BYTES_PER_SAMPLE=${MAX_BODY_BYTES}" \
  -e "S2_MAX_WALL_SECONDS_PER_SAMPLE=${MAX_WALL_SECONDS}" \
  "${IMAGE}" /s2_model_broker.py >/dev/null

trap 'docker rm -f "${BROKER_NAME}" >/dev/null 2>&1 || true' EXIT

export SKILLGUARD_ENABLE_STRACE=1
export SKILLGUARD_BROKER_URL="http://${BROKER_NAME}:8081/v1"
export SKILLGUARD_BROKER_TOKEN="${BROKER_TOKEN}"
export SKILLGUARD_BROKER_CONTAINER="${BROKER_NAME}"
export SKILLGUARD_BROKER_LOG="${BROKER_LOG}"
export SKILLGUARD_AGENT_RUNTIME_VERSION=opencode-1.18.10
export SKILLGUARD_RUNNER_IMAGE_DIGEST="${IMAGE_DIGEST}"
export SKILLGUARD_RUNNER_IMAGE="${IMAGE}"
export SKILLGUARD_BROKER_CONFIG_HASH="${BROKER_CONFIG_HASH}"
export SKILLGUARD_BROKER_LIMITS_HASH="${LIMITS_HASH}"

uv run python scripts/run_benchmark.py \
  "${COMMON_ARGS[@]}" "${EXTRA_ARGS[@]}" \
  --dynamic-executor agent_opencode \
  --preflight-receipt "${RECEIPT}"
