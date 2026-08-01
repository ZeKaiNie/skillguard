"""Guard the frozen S3 orchestration parameters against silent drift."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from run_benchmark import broker_limits_config_hash

RUN_SCRIPT = (ROOT / "scripts" / "s3_run.sh").read_text(encoding="utf-8")
SEQUENCE_SCRIPT = (ROOT / "scripts" / "s3_sequence.sh").read_text(encoding="utf-8")
DOCKERFILE = (ROOT / "docker" / "s2-runner" / "Dockerfile").read_text(encoding="utf-8")


def script_value(name: str) -> str:
    match = re.search(rf"^{name}=(\S+)$", RUN_SCRIPT, re.MULTILINE)
    assert match, f"{name} is not set in scripts/s3_run.sh"
    return match.group(1)


def test_per_sample_budgets_match_broker_limits_hash() -> None:
    args = argparse.Namespace(
        max_body_bytes_per_sample=int(script_value("MAX_BODY_BYTES")),
        max_input_tokens_per_sample=int(script_value("MAX_INPUT_TOKENS")),
        max_output_tokens_per_sample=int(script_value("MAX_OUTPUT_TOKENS")),
        max_requests_per_sample=int(script_value("MAX_REQUESTS")),
        max_wall_seconds_per_sample=float(script_value("MAX_WALL_SECONDS")),
    )
    # The value archived with s2-noise165-r2; both arms of S3 must reuse it.
    assert broker_limits_config_hash(args) == (
        "2d865a2bf993b41963d5cfda91d4280d7f1ed77466a97354ba16ff77cb632273"
    )


def test_frozen_protocol_arguments() -> None:
    for fragment in (
        "--split-file benchmarks/splits/noise.json",
        "--mode deep",
        "--use-llm",
        "--no-cache",
        "--concurrency 1",
        "--seed 42",
    ):
        assert fragment in RUN_SCRIPT


def test_agent_round_exports_every_required_provenance_variable() -> None:
    for name in (
        "SKILLGUARD_ENABLE_STRACE",
        "SKILLGUARD_BROKER_URL",
        "SKILLGUARD_BROKER_TOKEN",
        "SKILLGUARD_BROKER_CONTAINER",
        "SKILLGUARD_BROKER_LOG",
        "SKILLGUARD_AGENT_RUNTIME_VERSION",
        "SKILLGUARD_RUNNER_IMAGE_DIGEST",
        "SKILLGUARD_BROKER_CONFIG_HASH",
        "SKILLGUARD_BROKER_LIMITS_HASH",
    ):
        assert f"export {name}=" in RUN_SCRIPT
    assert "--preflight-receipt" in RUN_SCRIPT
    assert "s2_executor_preflight.py --receipt" in RUN_SCRIPT


def test_run_directory_is_never_reused() -> None:
    assert 'if [[ -d "${ART}/runs/${RUN_ID}" ]]; then' in RUN_SCRIPT


def test_sequence_is_interleaved_and_sequential() -> None:
    assert "for arm in legacy agent; do" in SEQUENCE_SCRIPT
    assert "&" not in SEQUENCE_SCRIPT.replace("2>&1", "").replace("&&", "")


def test_runner_image_is_pinned_by_digest_and_checksum() -> None:
    assert re.search(r"^FROM python@sha256:[0-9a-f]{64}$", DOCKERFILE, re.MULTILINE)
    assert re.search(r"^ARG OPENCODE_SHA256=[0-9a-f]{64}$", DOCKERFILE, re.MULTILINE)
    assert "sha256sum -c -" in DOCKERFILE
    assert 'ARG OPENCODE_VERSION=1.18.10' in DOCKERFILE


def test_no_credentials_are_embedded() -> None:
    assert "DASHSCOPE_API_KEY:?" in RUN_SCRIPT
    for line in RUN_SCRIPT.splitlines():
        if "DASHSCOPE_API_KEY" in line:
            assert "sk-" not in line


def test_scripts_are_executable() -> None:
    for name in ("s3_run.sh", "s3_sequence.sh"):
        mode = (ROOT / "scripts" / name).stat().st_mode
        assert mode & 0o111, f"scripts/{name} must be executable"


def test_dockerfile_digest_documented_in_protocol() -> None:
    protocol = (ROOT / "benchmarks" / "protocols" / "s3-noise165.md").read_text(
        encoding="utf-8"
    )
    base_digest = re.search(r"FROM python@(sha256:[0-9a-f]{64})", DOCKERFILE).group(1)
    tarball_digest = re.search(r"ARG OPENCODE_SHA256=([0-9a-f]{64})", DOCKERFILE).group(1)
    assert base_digest in protocol
    assert tarball_digest in protocol
