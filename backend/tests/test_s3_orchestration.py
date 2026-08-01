"""Behaviour tests for the fail-closed guards in the S3 series orchestrator."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import s3_orchestrate as s3
from run_benchmark import broker_limits_config_hash

DOCKERFILE = (ROOT / "docker" / "s2-runner" / "Dockerfile").read_text(encoding="utf-8")
PROTOCOL = (ROOT / s3.PROTOCOL_FILE).read_text(encoding="utf-8")


@pytest.fixture
def state() -> dict:
    return {
        "commit_sha": "a" * 40,
        "working_tree_dirty": False,
        "dataset_path": "/data/malskillbench",
        "runner_image": s3.RUNNER_IMAGE,
        "runner_image_digest": "sha256:" + "1" * 64,
        "agent_runtime_version": s3.AGENT_RUNTIME_VERSION,
        "split_file_sha256": "b" * 64,
        "dataset_sample_manifest_sha256": "a" * 64,
        "protocol_sha256": "c" * 64,
        "dockerfile_sha256": "d" * 64,
        "runner_policy_hash": "e" * 64,
        "broker_config_hash": "f" * 64,
        "broker_limits_hash": "0" * 64,
        "model": s3.MODEL,
        "budgets": dict(s3.BUDGETS),
    }


# --------------------------------------------------------------------------- #
# zero-overwrite: every target of every round is checked before any write
# --------------------------------------------------------------------------- #
def test_series_aborts_before_writing_when_any_later_round_exists(tmp_path, state):
    (tmp_path / "runs" / "s3-agent-r3").mkdir(parents=True)

    with pytest.raises(s3.SeriesError) as error:
        s3.assert_series_writes_nothing_existing(tmp_path, s3.SERIES)

    assert "s3-agent-r3" in str(error.value)
    # nothing for the first round was created while detecting the conflict
    assert not (tmp_path / "orchestration").exists()


def test_conflict_check_covers_logs_not_only_run_directories(tmp_path):
    stale = s3.round_paths(tmp_path, "s3-legacy-r1")["stdout_log"]
    stale.parent.mkdir(parents=True)
    stale.write_text("previous attempt", encoding="utf-8")

    assert stale in s3.conflicting_paths(tmp_path, ["s3-legacy-r1"])
    with pytest.raises(s3.SeriesError):
        s3.assert_series_writes_nothing_existing(tmp_path, ["s3-legacy-r1"])
    assert stale.read_text(encoding="utf-8") == "previous attempt"


def test_run_ids_outside_the_frozen_series_are_rejected():
    with pytest.raises(s3.SeriesError):
        s3.arm_for_run_id("s3-agent-r4")
    assert s3.arm_for_run_id("s3-legacy-r2") == "legacy"
    assert s3.arm_for_run_id("s3-agent-r2") == "agent"


def test_series_order_is_interleaved():
    assert s3.SERIES == (
        "s3-legacy-r1", "s3-agent-r1",
        "s3-legacy-r2", "s3-agent-r2",
        "s3-legacy-r3", "s3-agent-r3",
    )


# --------------------------------------------------------------------------- #
# no drift across the series
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "field, drifted",
    [
        ("commit_sha", "b" * 40),
        ("runner_image_digest", "sha256:" + "2" * 64),
        ("runner_policy_hash", "9" * 64),
        ("broker_limits_hash", "9" * 64),
        ("split_file_sha256", "9" * 64),
        ("protocol_sha256", "9" * 64),
    ],
)
def test_any_drift_between_rounds_aborts(state, field, drifted):
    manifest = s3.build_series_manifest(state, s3.SERIES)
    later = {**state, field: drifted}

    with pytest.raises(s3.SeriesError) as error:
        s3.verify_state_matches(manifest, later)
    assert field in str(error.value)


def test_dirty_tree_aborts_even_without_drift(state):
    manifest = s3.build_series_manifest(state, s3.SERIES)
    with pytest.raises(s3.SeriesError, match="dirty"):
        s3.verify_state_matches(manifest, {**state, "working_tree_dirty": True})


def test_manifest_is_written_once_and_reused(tmp_path, state):
    path = tmp_path / "s3-series-manifest.json"
    first = s3.load_or_create_series_manifest(path, state)
    second = s3.load_or_create_series_manifest(path, state)

    assert first == second == json.loads(path.read_text(encoding="utf-8"))
    with pytest.raises(s3.SeriesError):
        s3.load_or_create_series_manifest(path, {**state, "commit_sha": "c" * 40})


# --------------------------------------------------------------------------- #
# the protocol card is verified at runtime, not just documented
# --------------------------------------------------------------------------- #
def test_documented_hashes_match_the_live_code():
    documented = s3.documented_hashes(PROTOCOL)
    limits = argparse.Namespace(**s3.BUDGETS)
    # The dataset manifest hash is checked at run time; the dataset is not in CI.
    computed = {
        "split_file_sha256": s3.file_sha256(ROOT / s3.SPLIT_FILE),
        "runner_policy_hash": s3.RunnerPolicy().hash(),
        "broker_config_hash": s3.file_sha256(ROOT / s3.BROKER_SCRIPT),
        "broker_limits_hash": broker_limits_config_hash(limits),
    }
    assert "dataset_sample_manifest_sha256" in documented
    assert {key: documented[key] for key in computed} == computed
    s3.verify_documented_hashes(computed, {key: documented[key] for key in computed})


def test_hash_mismatch_with_the_protocol_card_aborts(state):
    documented = {"broker_limits_hash": "9" * 64}
    with pytest.raises(s3.SeriesError, match="broker_limits_hash"):
        s3.verify_documented_hashes(state, documented)


def test_formal_round_rejects_extra_benchmark_arguments(tmp_path, state):
    manifest = s3.build_series_manifest(state, s3.SERIES)
    with pytest.raises(s3.SeriesError, match="rejects extra"):
        s3.run_round(
            "s3-legacy-r1",
            dataset=tmp_path,
            artifacts=tmp_path,
            manifest=manifest,
            api_key="k",
            extra=["--stop-after", "3"],
        )


def test_benchmark_command_pins_the_protocol(tmp_path):
    command = " ".join(s3.benchmark_command("s3-agent-r1", "agent", tmp_path, tmp_path))
    for fragment in (
        f"--split-file {s3.SPLIT_FILE}",
        "--mode deep",
        "--use-llm",
        "--no-cache",
        "--seed 42",
        "--concurrency 1",
        "--dynamic-executor agent_opencode",
        "--max-requests-per-sample 64",
    ):
        assert fragment in command
    legacy = s3.benchmark_command("s3-legacy-r1", "legacy", tmp_path, tmp_path)
    assert "legacy_sandbox" in legacy


def test_agent_round_env_carries_every_required_provenance_variable(tmp_path, state):
    env = s3.agent_env(state, "sg-s2-broker-x", tmp_path / "broker.jsonl", "token")
    assert set(env) == {
        "SKILLGUARD_ENABLE_STRACE",
        "SKILLGUARD_BROKER_URL",
        "SKILLGUARD_BROKER_TOKEN",
        "SKILLGUARD_BROKER_CONTAINER",
        "SKILLGUARD_BROKER_LOG",
        "SKILLGUARD_AGENT_RUNTIME_VERSION",
        "SKILLGUARD_RUNNER_IMAGE",
        "SKILLGUARD_RUNNER_IMAGE_DIGEST",
        "SKILLGUARD_BROKER_CONFIG_HASH",
        "SKILLGUARD_BROKER_LIMITS_HASH",
    }
    assert env["SKILLGUARD_BROKER_URL"].endswith(f":{s3.BROKER_PORT}/v1")


# --------------------------------------------------------------------------- #
# broker readiness gate
# --------------------------------------------------------------------------- #
def test_round_waits_until_the_broker_accepts_connections():
    answers = iter([False, False, True])
    slept: list[float] = []

    s3.wait_for_broker_ready(
        lambda: next(answers), interval=0.5, sleep=slept.append, now=lambda: 0.0
    )

    assert slept == [0.5, 0.5]


def test_round_aborts_when_the_broker_never_listens():
    clock = iter([0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0])

    with pytest.raises(s3.SeriesError, match="did not accept connections"):
        s3.wait_for_broker_ready(
            lambda: False, timeout=2.0, interval=0.1,
            sleep=lambda _: None, now=lambda: next(clock),
        )


# --------------------------------------------------------------------------- #
# per-round archiving and hash scope
# --------------------------------------------------------------------------- #
def test_archive_moves_every_orchestration_artifact_and_hashes_the_round(tmp_path):
    run_id = "s3-agent-r1"
    paths = s3.round_paths(tmp_path, run_id)
    paths["staging"].mkdir(parents=True)
    for name in ("receipt", "preflight_log", "broker_log", "stdout_log", "state"):
        paths[name].write_text(name, encoding="utf-8")
    (paths["run_dir"] / "samples").mkdir(parents=True)
    (paths["run_dir"] / "samples" / "one.json").write_text("{}", encoding="utf-8")
    (paths["run_dir"] / "config.json").write_text("{}", encoding="utf-8")

    manifest = s3.archive_round(tmp_path, run_id)

    archived = {p.name for p in (paths["run_dir"] / "orchestration").iterdir()}
    assert archived == {
        "preflight-receipt.json", "preflight.log",
        "broker-events.jsonl", "stdout.log", "round-state.json",
    }
    hashed = {line.split("  ", 1)[1] for line in manifest.read_text().strip().splitlines()}
    assert hashed == {
        "config.json",
        "samples/one.json",
        "orchestration/preflight-receipt.json",
        "orchestration/preflight.log",
        "orchestration/broker-events.jsonl",
        "orchestration/stdout.log",
        "orchestration/round-state.json",
    }
    assert not paths["staging"].exists()


def test_archive_refuses_when_the_round_produced_no_run_directory(tmp_path):
    with pytest.raises(s3.SeriesError, match="never created"):
        s3.archive_round(tmp_path, "s3-agent-r1")


# --------------------------------------------------------------------------- #
# reproducible runner image
# --------------------------------------------------------------------------- #
def test_runner_image_is_pinned_by_digest_and_checksum():
    base = re.search(r"^FROM python@(sha256:[0-9a-f]{64})$", DOCKERFILE, re.MULTILINE)
    tarball = re.search(r"^ARG OPENCODE_SHA256=([0-9a-f]{64})$", DOCKERFILE, re.MULTILINE)
    assert base and tarball
    assert "sha256sum -c -" in DOCKERFILE
    assert f"ARG OPENCODE_VERSION={s3.AGENT_RUNTIME_VERSION.removeprefix('opencode-')}" in DOCKERFILE
    assert base.group(1) in PROTOCOL
    assert tarball.group(1) in PROTOCOL
