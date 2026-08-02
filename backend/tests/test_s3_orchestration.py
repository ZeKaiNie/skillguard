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
        "sample_identity_sha256": "a" * 64,
        "content_tree_sha256": "7" * 64,
        "protocol_sha256": "c" * 64,
        "dockerfile_sha256": "d" * 64,
        "runner_policy_hash": "e" * 64,
        "broker_config_hash": "f" * 64,
        "broker_limits_hash": "0" * 64,
        "model": s3.MODEL,
        "thinking_mode": s3.THINKING_MODE,
        "budgets": dict(s3.BUDGETS),
    }


def write_sample(root: Path, skill_id: str, body: str = "# skill\n") -> dict:
    directory = root / skill_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "SKILL.md").write_text(body, encoding="utf-8")
    return {"label": "malicious", "skill_id": skill_id, "dir_path": str(directory)}


SPLIT_IDS = frozenset(f"sample-{index:03d}" for index in range(s3.EXPECTED_SAMPLES))


def rehash(run_dir: Path) -> None:
    (run_dir / "hashes.sha256").write_text(
        "\n".join(s3.round_hash_lines(run_dir)) + "\n", encoding="utf-8"
    )


def attempt_record(run_id: str, arm: str, attempt_id: str) -> str:
    return json.dumps(
        {
            "schema": s3.ATTEMPT_SCHEMA,
            "attempt_id": attempt_id,
            "run_id": run_id,
            "arm": arm,
            "formal": True,
            "boot_id": "boot-0",
            "pid": 4242,
        }
    )


def complete_round(
    tmp_path: Path,
    run_id: str,
    arm: str | None = None,
    *,
    attempt_id: str | None = None,
    ledger: bool = False,
) -> Path:
    """Materialise a round exactly as a successful, archived round looks."""
    arm = arm or s3.arm_for_run_id(run_id)
    attempt_id = attempt_id or f"{run_id}-att-20260801T000000Z-cafebabe"
    run_dir = s3.round_paths(tmp_path, run_id)["run_dir"]
    samples = run_dir / "samples"
    samples.mkdir(parents=True)
    for skill_id in sorted(SPLIT_IDS):
        (samples / f"{skill_id}.json").write_text("{}", encoding="utf-8")
    (run_dir / "config.json").write_text(
        json.dumps({"utc_finished_at": "2026-08-01T00:00:00Z", "expected_sample_count": 165}),
        encoding="utf-8",
    )
    for name in ("summary.json", "summary.md", "content-tree-manifest.json"):
        (run_dir / name).write_text("{}", encoding="utf-8")
    archived = run_dir / "orchestration"
    archived.mkdir()
    for name in s3.REQUIRED_ORCHESTRATION_ARTIFACTS[arm]:
        payload = attempt_record(run_id, arm, attempt_id) if name == s3.ATTEMPT_FILE else "{}"
        (archived / name).write_text(payload, encoding="utf-8")
    rehash(run_dir)
    if ledger:
        s3.append_ledger(tmp_path, "attempt-started", attempt_id=attempt_id, run_id=run_id, arm=arm)
        s3.append_ledger(
            tmp_path, "attempt-completed", attempt_id=attempt_id, run_id=run_id, arm=arm
        )
    return run_dir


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
# the frozen order is enforced at run time, not only by the SERIES constant
# --------------------------------------------------------------------------- #
def test_the_last_round_cannot_run_first(tmp_path):
    with pytest.raises(s3.SeriesError, match="earlier rounds are not complete") as error:
        s3.assert_round_is_next(tmp_path, "s3-agent-r3")
    assert "s3-legacy-r1" in str(error.value)


def test_a_round_cannot_be_skipped(tmp_path):
    complete_round(tmp_path, "s3-legacy-r1")
    s3.assert_round_is_next(tmp_path, "s3-agent-r1")

    with pytest.raises(s3.SeriesError, match="s3-agent-r1"):
        s3.assert_round_is_next(tmp_path, "s3-legacy-r2")


def test_a_partial_earlier_round_does_not_count_as_complete(tmp_path):
    complete_round(tmp_path, "s3-legacy-r1")
    samples = s3.round_paths(tmp_path, "s3-legacy-r1")["run_dir"] / "samples"
    min(samples.glob("*.json")).unlink()

    with pytest.raises(s3.SeriesError, match="earlier rounds are not complete"):
        s3.assert_round_is_next(tmp_path, "s3-agent-r1")


def test_an_earlier_round_cannot_be_back_filled_after_a_later_one_started(tmp_path):
    complete_round(tmp_path, "s3-legacy-r1")
    complete_round(tmp_path, "s3-agent-r1")
    s3.round_paths(tmp_path, "s3-agent-r2")["staging"].mkdir(parents=True)

    with pytest.raises(s3.SeriesError, match="later rounds already have artifacts"):
        s3.assert_round_is_next(tmp_path, "s3-legacy-r2")


def test_remaining_rounds_resumes_at_the_first_incomplete_round(tmp_path):
    assert s3.remaining_rounds(tmp_path) == list(s3.SERIES)
    complete_round(tmp_path, "s3-legacy-r1")
    assert s3.remaining_rounds(tmp_path) == list(s3.SERIES[1:])


# --------------------------------------------------------------------------- #
# a round counts only if it is whole
# --------------------------------------------------------------------------- #
def test_exit_zero_with_partial_samples_is_not_a_complete_round(tmp_path):
    complete_round(tmp_path, "s3-agent-r1")
    samples = s3.round_paths(tmp_path, "s3-agent-r1")["run_dir"] / "samples"
    for path in sorted(samples.glob("*.json"))[100:]:
        path.unlink()

    with pytest.raises(s3.SeriesError, match="100 sample records, expected 165"):
        s3.validate_round_output_before_archive(tmp_path, "s3-agent-r1", "agent")


def test_unfinished_config_or_missing_summary_is_not_a_complete_round(tmp_path):
    complete_round(tmp_path, "s3-agent-r1")
    run_dir = s3.round_paths(tmp_path, "s3-agent-r1")["run_dir"]
    (run_dir / "config.json").write_text(
        json.dumps({"expected_sample_count": 165}), encoding="utf-8"
    )
    (run_dir / "summary.json").unlink()

    with pytest.raises(s3.SeriesError) as error:
        s3.validate_round_output_before_archive(tmp_path, "s3-agent-r1", "agent")
    assert "utc_finished_at" in str(error.value)
    assert "summary.json" in str(error.value)


def test_agent_round_without_receipt_or_broker_log_is_not_complete(tmp_path):
    complete_round(tmp_path, "s3-agent-r1")
    archived = s3.round_paths(tmp_path, "s3-agent-r1")["run_dir"] / "orchestration"
    (archived / "preflight-receipt.json").unlink()
    (archived / "broker-events.jsonl").unlink()

    with pytest.raises(s3.SeriesError) as error:
        s3.validate_round_output_before_archive(tmp_path, "s3-agent-r1", "agent")
    assert "preflight-receipt.json" in str(error.value)
    assert "broker-events.jsonl" in str(error.value)


def test_legacy_round_requires_an_explicit_not_applicable_record(tmp_path):
    run_dir = complete_round(tmp_path, "s3-legacy-r1")
    s3.validate_round_output_before_archive(tmp_path, "s3-legacy-r1", "legacy")

    (run_dir / "orchestration" / "agent-provenance-not-applicable.json").unlink()
    rehash(run_dir)
    with pytest.raises(s3.SeriesError, match="agent-provenance-not-applicable"):
        s3.validate_round_output_before_archive(tmp_path, "s3-legacy-r1", "legacy")


# --------------------------------------------------------------------------- #
# recovery only accepts an archived, attested, unmodified round
# --------------------------------------------------------------------------- #
def test_an_aborted_round_is_never_a_complete_prefix(tmp_path):
    run_dir = complete_round(tmp_path, "s3-legacy-r1")
    s3.mark_round_aborted(tmp_path, "s3-legacy-r1", "platform restart")
    rehash(run_dir)  # even a re-hashed, otherwise complete-looking round

    assert not s3.round_is_complete(tmp_path, "s3-legacy-r1")
    assert s3.remaining_rounds(tmp_path) == list(s3.SERIES)
    with pytest.raises(s3.SeriesError, match="earlier rounds are not complete"):
        s3.assert_round_is_next(tmp_path, "s3-agent-r1")


def test_artifacts_left_in_staging_are_not_a_complete_prefix(tmp_path):
    run_dir = complete_round(tmp_path, "s3-legacy-r1")
    s3.round_paths(tmp_path, "s3-legacy-r1")["stdout_log"].parent.mkdir(parents=True)
    s3.round_paths(tmp_path, "s3-legacy-r1")["stdout_log"].write_text("x", encoding="utf-8")

    with pytest.raises(s3.SeriesError, match="was not archived"):
        s3.validate_archived_round(tmp_path, "s3-legacy-r1", "legacy")
    assert run_dir.is_dir()


def test_missing_or_corrupt_hash_manifest_blocks_the_next_round(tmp_path):
    run_dir = complete_round(tmp_path, "s3-legacy-r1")
    manifest = run_dir / "hashes.sha256"
    manifest.unlink()
    with pytest.raises(s3.SeriesError, match="missing hashes.sha256"):
        s3.validate_archived_round(tmp_path, "s3-legacy-r1", "legacy")

    manifest.write_text(f"{'0' * 64}  config.json\n", encoding="utf-8")
    with pytest.raises(s3.SeriesError) as error:
        s3.validate_archived_round(tmp_path, "s3-legacy-r1", "legacy")
    assert "config.json was modified after archiving" in str(error.value)
    assert "summary.json is not covered by hashes.sha256" in str(error.value)


def test_a_sample_edited_after_archiving_fails_hash_verification(tmp_path):
    run_dir = complete_round(tmp_path, "s3-agent-r1")
    s3.validate_archived_round(tmp_path, "s3-agent-r1", "agent", expected_ids=SPLIT_IDS)

    edited = run_dir / "samples" / "sample-004.json"
    edited.write_text('{"decision": "allow"}', encoding="utf-8")

    with pytest.raises(s3.SeriesError, match="samples/sample-004.json was modified"):
        s3.validate_archived_round(tmp_path, "s3-agent-r1", "agent", expected_ids=SPLIT_IDS)


def test_extra_or_deleted_files_after_archiving_fail_verification(tmp_path):
    run_dir = complete_round(tmp_path, "s3-agent-r1")
    (run_dir / "orchestration" / "note.txt").write_text("added later", encoding="utf-8")
    (run_dir / "summary.md").unlink()

    with pytest.raises(s3.SeriesError) as error:
        s3.validate_archived_round(tmp_path, "s3-agent-r1", "agent")
    assert "orchestration/note.txt is not covered by hashes.sha256" in str(error.value)
    assert "summary.md is in hashes.sha256 but missing from the round" in str(error.value)


def test_wrong_sample_ids_or_unparseable_records_fail_verification(tmp_path):
    run_dir = complete_round(tmp_path, "s3-agent-r1")
    renamed = run_dir / "samples" / "sample-000.json"
    renamed.rename(run_dir / "samples" / "not-in-the-split.json")
    (run_dir / "samples" / "sample-001.json").write_text("{oops", encoding="utf-8")
    rehash(run_dir)

    with pytest.raises(s3.SeriesError) as error:
        s3.validate_archived_round(tmp_path, "s3-agent-r1", "agent", expected_ids=SPLIT_IDS)
    assert "sample ids do not match the frozen split" in str(error.value)
    assert "unparseable sample records" in str(error.value)


def test_a_correctly_archived_round_passes_and_unblocks_the_next_one(tmp_path):
    complete_round(tmp_path, "s3-legacy-r1")
    s3.validate_archived_round(tmp_path, "s3-legacy-r1", "legacy", expected_ids=SPLIT_IDS)

    assert s3.remaining_rounds(tmp_path, expected_ids=SPLIT_IDS) == list(s3.SERIES[1:])
    s3.assert_round_is_next(tmp_path, "s3-agent-r1", expected_ids=SPLIT_IDS)


def test_archive_failure_is_reported_and_leaves_artifacts_in_place(tmp_path):
    run_id = "s3-agent-r1"
    paths = s3.round_paths(tmp_path, run_id)
    paths["staging"].mkdir(parents=True)
    paths["stdout_log"].write_text("log", encoding="utf-8")
    (paths["run_dir"] / "samples").mkdir(parents=True)

    with pytest.raises(s3.SeriesError, match="missing orchestration artifacts"):
        s3.archive_round(tmp_path, run_id, "agent")

    marker = s3.mark_round_aborted(tmp_path, run_id, "archive failed")
    assert json.loads(marker.read_text(encoding="utf-8"))["run_id"] == run_id
    assert (paths["run_dir"] / "orchestration" / "stdout.log").is_file()
    assert not (paths["run_dir"] / "hashes.sha256").exists()


# --------------------------------------------------------------------------- #
# dataset identity and dataset content are pinned separately
# --------------------------------------------------------------------------- #
def test_sample_identity_hash_ignores_where_the_dataset_is_mounted(tmp_path):
    here = [write_sample(tmp_path / "a", "skill-1"), write_sample(tmp_path / "a", "skill-2")]
    there = [write_sample(tmp_path / "b", "skill-2"), write_sample(tmp_path / "b", "skill-1")]

    assert s3.sample_identity_hash(here) == s3.sample_identity_hash(there)
    assert s3.sample_identity_hash(here) != s3.sample_identity_hash(here[:1])


def test_editing_one_sample_file_in_place_changes_the_content_tree_hash(tmp_path):
    samples = [write_sample(tmp_path, "skill-1"), write_sample(tmp_path, "skill-2")]
    identity, before = s3.sample_identity_hash(samples), s3.content_tree_hash(samples)

    (tmp_path / "skill-2" / "SKILL.md").write_text("# skill\nrm -rf /\n", encoding="utf-8")

    # ids and paths are unchanged, so only the content hash can catch this
    assert s3.sample_identity_hash(samples) == identity
    assert s3.content_tree_hash(samples) != before


def test_content_tree_hash_covers_added_files_modes_and_symlinks(tmp_path):
    samples = [write_sample(tmp_path, "skill-1")]
    baseline = s3.content_tree_hash(samples)

    added = tmp_path / "skill-1" / "payload.sh"
    added.write_text("#!/bin/sh\n", encoding="utf-8")
    with_file = s3.content_tree_hash(samples)
    added.chmod(0o755)
    with_mode = s3.content_tree_hash(samples)
    (tmp_path / "skill-1" / "link").symlink_to("/etc/passwd")
    with_symlink = s3.content_tree_hash(samples)

    assert len({baseline, with_file, with_mode, with_symlink}) == 4


def test_content_drift_between_rounds_aborts(state):
    manifest = s3.build_series_manifest(state, s3.SERIES)
    with pytest.raises(s3.SeriesError, match="content_tree_sha256"):
        s3.verify_state_matches(manifest, {**state, "content_tree_sha256": "9" * 64})


# --------------------------------------------------------------------------- #
# the host environment cannot change frozen model behaviour
# --------------------------------------------------------------------------- #
def test_host_thinking_mode_cannot_leak_into_a_round():
    host = {
        "PATH": "/usr/bin",
        "SKILLGUARD_ENABLE_THINKING": "1",
        "SKILLGUARD_MODEL": "some-other-model",
        "SKILLGUARD_BASE_URL": "http://evil.invalid",
        "SKILLGUARD_JUDGE_MODEL": "some-other-judge",
        "SKILLGUARD_ENABLE_STRACE": "1",
    }
    env = s3.child_env(host, "key")

    assert s3.THINKING_MODE == "default"
    assert "SKILLGUARD_ENABLE_THINKING" not in env
    assert "SKILLGUARD_ENABLE_STRACE" not in env  # legacy rounds must not get strace
    assert env["SKILLGUARD_MODEL"] == s3.MODEL
    assert env["SKILLGUARD_JUDGE_MODEL"] == s3.MODEL
    assert env["SKILLGUARD_BASE_URL"] == s3.BASE_URL
    assert env["PATH"] == "/usr/bin"


def test_agent_round_env_comes_from_the_frozen_state_not_the_host(state, tmp_path):
    host = {"SKILLGUARD_RUNNER_IMAGE_DIGEST": "sha256:" + "9" * 64}
    extra = s3.agent_env(state, "broker", tmp_path / "broker.jsonl", "token")
    env = s3.child_env(host, "key", extra=extra)

    assert env["SKILLGUARD_RUNNER_IMAGE_DIGEST"] == state["runner_image_digest"]
    assert env["SKILLGUARD_ENABLE_STRACE"] == "1"


def test_thinking_mode_is_part_of_the_frozen_series_state(state):
    manifest = s3.build_series_manifest(state, s3.SERIES)
    with pytest.raises(s3.SeriesError, match="thinking_mode"):
        s3.verify_state_matches(manifest, {**state, "thinking_mode": "enabled"})


def test_no_behaviour_relevant_variable_is_left_to_the_host(state, tmp_path):
    """A new SKILLGUARD_* knob in run_benchmark must be frozen here too."""
    source = (ROOT / "scripts" / "run_benchmark.py").read_text(encoding="utf-8")
    read_by_benchmark = set(re.findall(r"SKILLGUARD_[A-Z_]+", source))
    managed = set(s3.llm_env("k")) | set(
        s3.agent_env(state, "broker", tmp_path / "broker.jsonl", "token")
    )
    deliberately_unset = {
        "SKILLGUARD_ENABLE_THINKING",  # frozen as "default": the variable stays unset
        "SKILLGUARD_RUN_ID",  # passed as --run-id
        "SKILLGUARD_ATTEMPT_ID",  # set per sample by the executor
        "SKILLGUARD_PREFLIGHT_IMAGE",  # only for the preflight subprocess
    }
    assert read_by_benchmark - managed - deliberately_unset == set()

    host = dict.fromkeys(read_by_benchmark, "host-value")
    env = s3.child_env(host, "key")
    assert "host-value" not in env.values()
    assert {key for key in env if key.startswith("SKILLGUARD_")} == {
        key for key in s3.llm_env("k") if key.startswith("SKILLGUARD_")
    }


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
    assert "sample_identity_sha256" in documented
    assert "content_tree_sha256" in documented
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
    for name in ("receipt", "preflight_log", "broker_log", "stdout_log", "state", "attempt"):
        paths[name].write_text(name, encoding="utf-8")
    (paths["run_dir"] / "samples").mkdir(parents=True)
    (paths["run_dir"] / "samples" / "one.json").write_text("{}", encoding="utf-8")
    (paths["run_dir"] / "config.json").write_text("{}", encoding="utf-8")

    (paths["run_dir"] / "summary.json").write_text("{}", encoding="utf-8")

    manifest = s3.archive_round(tmp_path, run_id, "agent")

    archived = {p.name for p in (paths["run_dir"] / "orchestration").iterdir()}
    assert archived == {
        "preflight-receipt.json", "preflight.log", "broker-events.jsonl",
        "stdout.log", "round-state.json", s3.ATTEMPT_FILE,
    }
    hashed = {line.split("  ", 1)[1] for line in manifest.read_text().strip().splitlines()}
    assert hashed == {
        "config.json",
        "summary.json",
        "samples/one.json",
        "orchestration/preflight-receipt.json",
        "orchestration/preflight.log",
        "orchestration/broker-events.jsonl",
        "orchestration/stdout.log",
        "orchestration/round-state.json",
        f"orchestration/{s3.ATTEMPT_FILE}",
    }
    assert not paths["staging"].exists()


def test_archive_refuses_when_the_round_produced_no_run_directory(tmp_path):
    with pytest.raises(s3.SeriesError, match="never created"):
        s3.archive_round(tmp_path, "s3-agent-r1", "agent")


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


# --------------------------------------------------------------------------- #
# attempts: one round id, many executions, exactly one canonical
# --------------------------------------------------------------------------- #
def dead_attempt(tmp_path: Path, run_id: str, samples: int = 29) -> str:
    """An execution the host killed mid-round: records on disk, nothing archived."""
    arm = s3.arm_for_run_id(run_id)
    attempt_id = s3.new_attempt_id(run_id)
    paths = s3.round_paths(tmp_path, run_id)
    sample_dir = paths["run_dir"] / "samples"
    sample_dir.mkdir(parents=True)
    for skill_id in sorted(SPLIT_IDS)[:samples]:
        (sample_dir / f"{skill_id}.json").write_text("{}", encoding="utf-8")
    (paths["run_dir"] / "config.json").write_text(
        json.dumps({"utc_finished_at": None}), encoding="utf-8"
    )
    paths["staging"].mkdir(parents=True)
    paths["attempt"].write_text(
        json.dumps(
            {
                "schema": s3.ATTEMPT_SCHEMA,
                "attempt_id": attempt_id,
                "run_id": run_id,
                "arm": arm,
                "boot_id": "boot-of-a-host-that-is-gone",
                "pid": 4242,
            }
        ),
        encoding="utf-8",
    )
    paths["stdout_log"].write_text("[deep 29/165]\n", encoding="utf-8")
    s3.append_ledger(
        tmp_path, "attempt-started", attempt_id=attempt_id, run_id=run_id, arm=arm,
        pid=4242,
    )
    return attempt_id


def test_attempt_ids_are_unique_per_execution_of_a_frozen_round_id():
    first, second = s3.new_attempt_id("s3-legacy-r1"), s3.new_attempt_id("s3-legacy-r1")
    assert first != second
    assert first.startswith("s3-legacy-r1-att-")


def test_the_ledger_is_chained_and_rejects_a_silently_edited_record(tmp_path):
    s3.append_ledger(tmp_path, "attempt-started", attempt_id="a1", run_id="s3-legacy-r1")
    s3.append_ledger(tmp_path, "attempt-completed", attempt_id="a1", run_id="s3-legacy-r1")
    assert len(s3.verify_ledger(tmp_path)) == 2

    path = s3.ledger_path(tmp_path)
    first, second = path.read_text(encoding="utf-8").splitlines()
    record = json.loads(first)
    record["run_id"] = "s3-agent-r3"
    path.write_text(json.dumps(record, sort_keys=True) + "\n" + second + "\n", encoding="utf-8")

    with pytest.raises(s3.SeriesError, match="record_sha256 does not match"):
        s3.verify_ledger(tmp_path)


def test_the_ledger_rejects_a_dropped_record(tmp_path):
    s3.append_ledger(tmp_path, "attempt-started", attempt_id="a1", run_id="s3-legacy-r1")
    s3.append_ledger(tmp_path, "attempt-started", attempt_id="a2", run_id="s3-agent-r1")
    path = s3.ledger_path(tmp_path)
    path.write_text(path.read_text(encoding="utf-8").splitlines()[1] + "\n", encoding="utf-8")

    with pytest.raises(s3.SeriesError, match="seq is"):
        s3.verify_ledger(tmp_path)


def test_an_archived_round_must_name_the_attempt_that_produced_it(tmp_path):
    run_dir = complete_round(tmp_path, "s3-legacy-r1", ledger=True)
    s3.verify_ledger_matches_rounds(tmp_path, expected_ids=SPLIT_IDS)

    (run_dir / "orchestration" / s3.ATTEMPT_FILE).write_text(
        attempt_record("s3-agent-r2", "agent", "s3-agent-r2-att-x"), encoding="utf-8"
    )
    rehash(run_dir)
    with pytest.raises(s3.SeriesError, match="belongs to s3-agent-r2"):
        s3.validate_archived_round(tmp_path, "s3-legacy-r1", "legacy", expected_ids=SPLIT_IDS)


def test_an_archived_round_without_a_ledger_entry_is_rejected(tmp_path):
    complete_round(tmp_path, "s3-legacy-r1")

    with pytest.raises(s3.SeriesError, match="ledger records no completed attempt"):
        s3.verify_ledger_matches_rounds(tmp_path, expected_ids=SPLIT_IDS)


def test_two_canonical_attempts_for_one_round_are_rejected(tmp_path):
    complete_round(tmp_path, "s3-legacy-r1", attempt_id="att-1", ledger=True)
    s3.append_ledger(
        tmp_path, "attempt-completed", attempt_id="att-2", run_id="s3-legacy-r1", arm="legacy"
    )

    with pytest.raises(s3.SeriesError, match="2 completed attempts"):
        s3.verify_ledger_matches_rounds(tmp_path, expected_ids=SPLIT_IDS)


# --------------------------------------------------------------------------- #
# quarantine: freeing a round id without resuming, splicing or deleting anything
# --------------------------------------------------------------------------- #
def test_a_dead_attempt_blocks_its_round_until_it_is_quarantined(tmp_path):
    dead_attempt(tmp_path, "s3-legacy-r1")

    assert not s3.round_is_complete(tmp_path, "s3-legacy-r1", expected_ids=SPLIT_IDS)
    with pytest.raises(s3.SeriesError, match="already exist"):
        s3.assert_series_writes_nothing_existing(tmp_path, ["s3-legacy-r1"])
    with pytest.raises(s3.SeriesError, match="unresolved attempt"):
        s3.assert_retry_allowed(tmp_path, "s3-legacy-r1")


def test_quarantine_frees_the_round_id_and_keeps_every_byte(tmp_path):
    attempt_id = dead_attempt(tmp_path, "s3-legacy-r1")
    records = [p.name for p in (tmp_path / "runs" / "s3-legacy-r1" / "samples").iterdir()]

    state = s3.recover_round(
        tmp_path, "s3-legacy-r1", reason="vm-restart", expected_ids=SPLIT_IDS
    )

    assert state["status"] == "complete"
    assert s3.conflicting_paths(tmp_path, ["s3-legacy-r1"]) == []
    quarantine = s3.quarantine_dir(tmp_path, "s3-legacy-r1", attempt_id)
    kept = [p.name for p in (quarantine / "runs" / "s3-legacy-r1" / "samples").iterdir()]
    assert sorted(kept) == sorted(records)
    assert (quarantine / s3.QUARANTINE_HASHES).is_file()
    # the round may now be attempted again, and the ledger says why
    s3.assert_retry_allowed(tmp_path, "s3-legacy-r1")
    s3.assert_series_writes_nothing_existing(tmp_path, ["s3-legacy-r1"])
    quarantined = [r for r in s3.verify_ledger(tmp_path) if r["event"] == "attempt-quarantined"]
    assert [r["attempt_id"] for r in quarantined] == [attempt_id]
    assert quarantined[0]["reason"] == "vm-restart"


def test_quarantine_refuses_a_reason_that_is_not_an_infrastructure_failure(tmp_path):
    dead_attempt(tmp_path, "s3-legacy-r1")

    with pytest.raises(s3.SeriesError, match="frozen infrastructure reasons"):
        s3.recover_round(tmp_path, "s3-legacy-r1", reason="low-detection-rate")
    assert (tmp_path / "runs" / "s3-legacy-r1").is_dir()


def test_quarantine_refuses_while_the_attempt_is_still_running(tmp_path):
    # the ledger entry carries this host's boot id, so the attempt may still own the round
    dead_attempt(tmp_path, "s3-legacy-r1")

    with pytest.raises(s3.SeriesError, match="still running"):
        s3.recover_round(
            tmp_path, "s3-legacy-r1", reason="vm-restart", alive=lambda pid: pid == 4242
        )
    assert (tmp_path / "runs" / "s3-legacy-r1").is_dir()


def test_quarantine_refuses_to_touch_a_round_that_is_archived_and_valid(tmp_path):
    complete_round(tmp_path, "s3-legacy-r1", ledger=True)

    with pytest.raises(s3.SeriesError, match="nothing to recover"):
        s3.recover_round(
            tmp_path, "s3-legacy-r1", reason="vm-restart", expected_ids=SPLIT_IDS
        )


def test_quarantine_interrupted_by_another_restart_resumes(tmp_path):
    attempt_id = dead_attempt(tmp_path, "s3-legacy-r1")
    paths = s3.round_paths(tmp_path, "s3-legacy-r1")
    destination = s3.quarantine_dir(tmp_path, "s3-legacy-r1", attempt_id)

    # the host died after the run directory moved but before the staging did
    destination.mkdir(parents=True)
    (destination / s3.QUARANTINE_STATE).write_text(
        json.dumps({"attempt_id": attempt_id, "status": "in-progress", "moved": ["run_dir"]}),
        encoding="utf-8",
    )
    (destination / "runs").mkdir()
    paths["run_dir"].rename(destination / "runs" / "s3-legacy-r1")
    assert paths["staging"].is_dir()

    state = s3.recover_round(
        tmp_path, "s3-legacy-r1", reason="vm-restart", expected_ids=SPLIT_IDS
    )

    assert state["status"] == "complete"
    assert sorted(state["moved"]) == ["run_dir", "staging"]
    assert s3.conflicting_paths(tmp_path, ["s3-legacy-r1"]) == []
    assert (destination / "runs" / "s3-legacy-r1" / "samples").is_dir()
    assert (destination / "orchestration" / "s3-legacy-r1" / s3.ATTEMPT_FILE).is_file()


def test_quarantine_is_idempotent_and_appends_one_ledger_entry(tmp_path):
    dead_attempt(tmp_path, "s3-legacy-r1")
    s3.recover_round(tmp_path, "s3-legacy-r1", reason="vm-restart", expected_ids=SPLIT_IDS)
    before = s3.verify_ledger(tmp_path)

    with pytest.raises(s3.SeriesError, match="no unresolved attempt"):
        s3.recover_round(tmp_path, "s3-legacy-r1", reason="vm-restart", expected_ids=SPLIT_IDS)
    assert s3.verify_ledger(tmp_path) == before


def test_quarantine_stops_when_a_half_moved_path_exists_in_both_places(tmp_path):
    attempt_id = dead_attempt(tmp_path, "s3-legacy-r1")
    destination = s3.quarantine_dir(tmp_path, "s3-legacy-r1", attempt_id)
    (destination / "runs" / "s3-legacy-r1").mkdir(parents=True)

    with pytest.raises(s3.SeriesError, match="interrupted mid-move"):
        s3.recover_round(
            tmp_path, "s3-legacy-r1", reason="vm-restart", expected_ids=SPLIT_IDS
        )
    assert (tmp_path / "runs" / "s3-legacy-r1").is_dir()


def test_the_frozen_retry_limit_stops_a_fourth_attempt(tmp_path):
    for _ in range(s3.MAX_ATTEMPTS_PER_ROUND):
        dead_attempt(tmp_path, "s3-legacy-r1")
        s3.recover_round(tmp_path, "s3-legacy-r1", reason="vm-restart", expected_ids=SPLIT_IDS)

    with pytest.raises(s3.SeriesError, match=f"limit {s3.MAX_ATTEMPTS_PER_ROUND}"):
        s3.assert_retry_allowed(tmp_path, "s3-legacy-r1")


def test_quarantined_attempts_do_not_make_a_round_look_complete(tmp_path):
    dead_attempt(tmp_path, "s3-legacy-r1")
    s3.recover_round(tmp_path, "s3-legacy-r1", reason="vm-restart", expected_ids=SPLIT_IDS)

    assert s3.remaining_rounds(tmp_path, expected_ids=SPLIT_IDS) == list(s3.SERIES)
    with pytest.raises(s3.SeriesError, match="earlier rounds are not complete"):
        s3.assert_round_is_next(tmp_path, "s3-agent-r1", expected_ids=SPLIT_IDS)


def test_a_non_infrastructure_abort_leaves_the_round_blocked(tmp_path):
    attempt_id = dead_attempt(tmp_path, "s3-legacy-r1")
    s3.record_attempt_abort(
        tmp_path, attempt_id, "s3-legacy-r1", "legacy", "judge_unavailable", formal=True
    )

    events = [r["event"] for r in s3.verify_ledger(tmp_path)]
    assert events == ["attempt-started", "attempt-aborted"]
    with pytest.raises(s3.SeriesError, match="unresolved attempt"):
        s3.assert_retry_allowed(tmp_path, "s3-legacy-r1")
    with pytest.raises(s3.SeriesError, match="frozen infrastructure reasons"):
        s3.recover_round(tmp_path, "s3-legacy-r1", reason="judge_unavailable")


def test_the_protocol_card_states_the_frozen_retry_policy():
    assert f"At most **{s3.MAX_ATTEMPTS_PER_ROUND}** attempts per round id" in PROTOCOL
    for reason in s3.INFRASTRUCTURE_ABORT_REASONS:
        assert f"`{reason}`" in PROTOCOL
    assert "migration condition" in PROTOCOL
