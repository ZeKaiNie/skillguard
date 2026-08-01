#!/usr/bin/env bash
# Frozen S3 execution order: interleaved L1 -> A1 -> L2 -> A2 -> L3 -> A3.
#
#   DASHSCOPE_API_KEY=... scripts/s3_sequence.sh
#
# Interleaving keeps provider/VM drift from aligning with the arm, at the cost of
# a longer critical path. Rounds run strictly sequentially (concurrency 1, no
# parallel arms) so latency and resource measurements stay comparable.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ART="${SKILLGUARD_S3_ARTIFACTS:-${HOME}/s2-artifacts}"
mkdir -p "${ART}/logs"

for round in 1 2 3; do
  for arm in legacy agent; do
    run_id="s3-${arm}-r${round}"
    echo "=== ${run_id} start $(date -u +%FT%TZ) ==="
    "${REPO}/scripts/s3_run.sh" "${arm}" "${run_id}" \
      >"${ART}/logs/${run_id}.log" 2>&1
    echo "=== ${run_id} done  $(date -u +%FT%TZ) ==="
  done
done
