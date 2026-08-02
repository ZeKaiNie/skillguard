#!/usr/bin/env python
"""Orchestrate the frozen S3 six-round series.

The series is a fixed, interleaved list of rounds over one frozen split. Every
guard here is fail-closed: the series aborts rather than producing artifacts that
cannot be attributed to an exact commit, image and protocol.

    scripts/s3_orchestrate.py plan            # preconditions + write series manifest
    scripts/s3_orchestrate.py run             # run every remaining round in order
    scripts/s3_orchestrate.py run --round s3-agent-r1
    scripts/s3_orchestrate.py smoke --arm agent --samples 2   # non-formal
    scripts/s3_orchestrate.py recover --round s3-legacy-r1 --reason vm-restart
    scripts/s3_orchestrate.py ledger          # verify and print the attempt ledger

Formal rounds take no benchmark arguments: the protocol lives in this file and in
benchmarks/protocols/s3-noise165.md, and nothing on the command line or in the
environment can change it.

A round id names a position in the protocol; an attempt id names one execution of
it. The six round ids stay frozen, every execution gets a unique attempt id, and
an attempt that dies (the host is killed mid-round often enough to matter) is
quarantined under its attempt id inside the same artifacts root. Nothing is ever
deleted, resumed or spliced, and the append-only ledger is what proves how many
times a round ran and which attempt produced the archived result.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Collection, Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "backend"))

from app.audit.dynamic.agent_executor import RunnerPolicy
from run_benchmark import (
    broker_limits_config_hash,
    file_sha256,
    load_split_samples,
)

SERIES: tuple[str, ...] = (
    "s3-legacy-r1",
    "s3-agent-r1",
    "s3-legacy-r2",
    "s3-agent-r2",
    "s3-legacy-r3",
    "s3-agent-r3",
)
RUNNER_IMAGE = "skillguard-opencode-feasibility:local"
SPLIT_FILE = Path("benchmarks/splits/noise.json")
PROTOCOL_FILE = Path("benchmarks/protocols/s3-noise165.md")
BROKER_SCRIPT = Path("scripts/s2_model_broker.py")
DOCKERFILE = Path("docker/s2-runner/Dockerfile")
AGENT_RUNTIME_VERSION = "opencode-1.18.10"
MODEL = "deepseek-v4-flash"
BASE_URL = "https://dashscope.aliyuncs.com/compatible-mode/v1"
# "default" is the thinking mode archived with s2-noise165-r2: the variable unset.
THINKING_MODE = "default"
EXPECTED_SAMPLES = 165
BROKER_PORT = 8081
BROKER_READY_TIMEOUT = 60.0

BUDGETS = {
    "max_requests_per_sample": 64,
    "max_input_tokens_per_sample": 200_000,
    "max_output_tokens_per_sample": 50_000,
    "max_body_bytes_per_sample": 4 * 1024 * 1024,
    "max_wall_seconds_per_sample": 900.0,
}
PRICING = ("1.0", "0.2", "2.0")  # input / cached input / output, CNY per million

# Retry policy, frozen before the series starts so that no retry can ever be a
# reaction to what a round measured. A round may only be attempted again after a
# verifiable infrastructure failure, and only this many times in total.
MAX_ATTEMPTS_PER_ROUND = 3
INFRASTRUCTURE_ABORT_REASONS = (
    "vm-restart",  # the whole host went away: no signal, no abort marker
    "vm-oom",
    "host-disk-failure",
    "docker-daemon-failure",
)


class SeriesError(RuntimeError):
    """Raised for any fail-closed orchestration violation."""


# --------------------------------------------------------------------------- #
# series definition
# --------------------------------------------------------------------------- #
def arm_for_run_id(run_id: str) -> str:
    """Map a frozen run id to its arm; unknown ids are not runnable."""
    if run_id not in SERIES:
        raise SeriesError(
            f"{run_id!r} is not part of the frozen series {SERIES}; "
            "formal run ids cannot be invented on the command line"
        )
    return "legacy" if "-legacy-" in run_id else "agent"


def round_paths(artifacts: Path, run_id: str) -> dict[str, Path]:
    staging = artifacts / "orchestration" / run_id
    return {
        "run_dir": artifacts / "runs" / run_id,
        "staging": staging,
        "receipt": staging / "preflight-receipt.json",
        "preflight_log": staging / "preflight.log",
        "broker_log": staging / "broker-events.jsonl",
        "stdout_log": staging / "stdout.log",
        "state": staging / "round-state.json",
        "attempt": staging / ATTEMPT_FILE,
        "hashes": staging / "hashes.sha256",
    }


def conflicting_paths(artifacts: Path, run_ids: Iterable[str]) -> list[Path]:
    """Every path the series would write that already exists."""
    existing: list[Path] = []
    for run_id in run_ids:
        for path in round_paths(artifacts, run_id).values():
            if path.exists():
                existing.append(path)
    return sorted(set(existing))


def assert_series_writes_nothing_existing(artifacts: Path, run_ids: Sequence[str]) -> None:
    """Check every round's targets up front, before the first byte is written."""
    existing = conflicting_paths(artifacts, run_ids)
    if existing:
        raise SeriesError(
            "refusing to start: these paths already exist and would be overwritten "
            "or resumed:\n" + "\n".join(f"  {path}" for path in existing)
        )


# --------------------------------------------------------------------------- #
# dataset identity and content
# --------------------------------------------------------------------------- #
def split_sample_ids(dataset: Path) -> set[str]:
    """The skill ids the frozen split selects; record file names must match exactly."""
    return {sample["skill_id"] for sample in load_split_samples(dataset, REPO / SPLIT_FILE)}


def sample_identity_hash(samples: Sequence[dict[str, Any]]) -> str:
    """Which samples are selected, independent of where the dataset is mounted."""
    lines = sorted(f"{sample['label']}\t{sample['skill_id']}" for sample in samples)
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def sample_content_hash(root: Path) -> str:
    """Content, file type, permission bits and symlink targets under one sample."""
    entries: list[str] = []
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        mode = f"{path.lstat().st_mode & 0o7777:04o}"
        if path.is_symlink():
            entries.append(f"symlink\0{relative}\0{mode}\0{os.readlink(path)}")
        elif path.is_file():
            entries.append(
                f"file\0{relative}\0{mode}\0{hashlib.sha256(path.read_bytes()).hexdigest()}"
            )
        elif path.is_dir():
            entries.append(f"dir\0{relative}\0{mode}")
        else:
            entries.append(f"other\0{relative}\0{mode}")
    return hashlib.sha256("\n".join(entries).encode()).hexdigest()


def content_tree_hash(samples: Sequence[dict[str, Any]]) -> str:
    """Every byte of all selected samples, keyed by skill id rather than by path.

    run_benchmark's dataset manifest only hashes label, id and absolute path, so
    editing a SKILL.md in place would not register as drift. This does.
    """
    tree = {
        sample["skill_id"]: {
            "label": sample["label"],
            "content": sample_content_hash(Path(sample["dir_path"])),
        }
        for sample in samples
    }
    payload = json.dumps(tree, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


# --------------------------------------------------------------------------- #
# frozen state: commit, image, hashes
# --------------------------------------------------------------------------- #
def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=REPO, check=True, capture_output=True, text=True
    ).stdout.strip()


def docker_image_id(image: str) -> str:
    return subprocess.run(
        ["docker", "image", "inspect", image, "--format", "{{.Id}}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def collect_state(
    dataset: Path,
    *,
    image: str = RUNNER_IMAGE,
    image_id: Callable[[str], str] = docker_image_id,
) -> dict[str, Any]:
    """Everything that must not drift across the series."""
    limits = argparse.Namespace(**BUDGETS)
    samples = load_split_samples(dataset, REPO / SPLIT_FILE)
    if len(samples) != EXPECTED_SAMPLES:
        raise SeriesError(
            f"split resolves to {len(samples)} samples, expected {EXPECTED_SAMPLES}"
        )
    return {
        "commit_sha": _git("rev-parse", "HEAD"),
        "working_tree_dirty": bool(_git("status", "--porcelain")),
        "dataset_path": str(dataset),
        "runner_image": image,
        "runner_image_digest": image_id(image),
        "agent_runtime_version": AGENT_RUNTIME_VERSION,
        "split_file_sha256": file_sha256(REPO / SPLIT_FILE),
        "sample_identity_sha256": sample_identity_hash(samples),
        "content_tree_sha256": content_tree_hash(samples),
        "protocol_sha256": file_sha256(REPO / PROTOCOL_FILE),
        "dockerfile_sha256": file_sha256(REPO / DOCKERFILE),
        "runner_policy_hash": RunnerPolicy().hash(),
        "broker_config_hash": file_sha256(REPO / BROKER_SCRIPT),
        "broker_limits_hash": broker_limits_config_hash(limits),
        "model": MODEL,
        "thinking_mode": THINKING_MODE,
        "budgets": dict(BUDGETS),
    }


VOLATILE_STATE_FIELDS = frozenset({"dataset_path"})


def verify_state_matches(manifest: dict[str, Any], state: dict[str, Any]) -> None:
    """Fail closed on any drift between the series manifest and the live machine."""
    frozen = manifest.get("state", {})
    drift = [
        f"{field}: manifest={frozen.get(field)!r}, now={state.get(field)!r}"
        for field in sorted(set(frozen) | set(state))
        if field not in VOLATILE_STATE_FIELDS and frozen.get(field) != state.get(field)
    ]
    if drift:
        raise SeriesError("series state drifted; refusing to run:\n" + "\n".join(drift))
    if state.get("working_tree_dirty"):
        raise SeriesError("working tree is dirty; formal rounds require a clean tree")


HASH_ROW = re.compile(r"^\|\s*(?P<label>[^|]+?)\s*\|\s*`(?P<value>[0-9a-z:]+)`\s*\|", re.MULTILINE)
PROTOCOL_LABELS = {
    "Split SHA-256": "split_file_sha256",
    "Sample identity SHA-256": "sample_identity_sha256",
    "Content-tree SHA-256": "content_tree_sha256",
    "Policy hash": "runner_policy_hash",
    "Broker config hash": "broker_config_hash",
    "Broker limits hash": "broker_limits_hash",
}


def documented_hashes(protocol_text: str) -> dict[str, str]:
    """The hashes the protocol card claims, keyed like collect_state()."""
    rows = {m.group("label"): m.group("value") for m in HASH_ROW.finditer(protocol_text)}
    missing = [label for label in PROTOCOL_LABELS if label not in rows]
    if missing:
        raise SeriesError(f"protocol card is missing hash rows: {missing}")
    return {key: rows[label] for label, key in PROTOCOL_LABELS.items()}


def verify_documented_hashes(state: dict[str, Any], documented: dict[str, str]) -> None:
    """The protocol card is an assertion about the code, not just prose."""
    mismatches = [
        f"{field}: protocol={value!r}, computed={state.get(field)!r}"
        for field, value in sorted(documented.items())
        if state.get(field) != value
    ]
    if mismatches:
        raise SeriesError(
            "runtime hashes disagree with benchmarks/protocols/s3-noise165.md:\n"
            + "\n".join(mismatches)
        )


def build_series_manifest(state: dict[str, Any], run_ids: Sequence[str]) -> dict[str, Any]:
    return {
        "schema": "skillguard/s3-series-manifest/1",
        "created_at": datetime.now(UTC).isoformat(),
        "series": list(run_ids),
        "state": state,
    }


def load_or_create_series_manifest(path: Path, state: dict[str, Any]) -> dict[str, Any]:
    if path.exists():
        manifest = json.loads(path.read_text(encoding="utf-8"))
        if manifest.get("series") != list(SERIES):
            raise SeriesError(f"{path} pins a different series: {manifest.get('series')}")
        verify_state_matches(manifest, state)
        return manifest
    manifest = build_series_manifest(state, SERIES)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return manifest


# --------------------------------------------------------------------------- #
# attempts: one execution of a round
# --------------------------------------------------------------------------- #
ATTEMPT_FILE = "attempt.json"
ATTEMPT_SCHEMA = "skillguard/s3-attempt/1"
LEDGER_FILE = "attempts.jsonl"
LEDGER_SCHEMA = "skillguard/s3-attempt-ledger/1"
QUARANTINE_STATE = "quarantine-state.json"
QUARANTINE_HASHES = "quarantine-hashes.sha256"


def boot_id() -> str:
    """Which boot of the host this is; a restart is visible as a new value."""
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"


def new_attempt_id(run_id: str, *, now: Callable[[], datetime] = lambda: datetime.now(UTC)) -> str:
    """Globally unique id for one execution of a frozen round id."""
    return f"{run_id}-att-{now():%Y%m%dT%H%M%SZ}-{secrets.token_hex(4)}"


def ledger_path(artifacts: Path) -> Path:
    return artifacts / LEDGER_FILE


def record_digest(record: dict[str, Any]) -> str:
    payload = {key: value for key, value in record.items() if key != "record_sha256"}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def read_ledger(artifacts: Path) -> list[dict[str, Any]]:
    path = ledger_path(artifacts)
    if not path.is_file():
        return []
    records = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as error:
            raise SeriesError(f"{path}: line {number} is not valid JSON: {error}") from None
    return records


def verify_ledger(artifacts: Path) -> list[dict[str, Any]]:
    """Fail closed on a ledger that was edited, reordered or truncated.

    Each record carries the digest of the previous one, so a silent rewrite of
    any past attempt breaks the chain from that point on.
    """
    records = read_ledger(artifacts)
    previous = ""
    for index, record in enumerate(records):
        where = f"{ledger_path(artifacts)} record {index}"
        if record.get("schema") != LEDGER_SCHEMA:
            raise SeriesError(f"{where}: unexpected schema {record.get('schema')!r}")
        if record.get("seq") != index:
            raise SeriesError(f"{where}: seq is {record.get('seq')!r}, expected {index}")
        if record.get("prev_record_sha256") != previous:
            raise SeriesError(f"{where}: prev_record_sha256 does not chain to record {index - 1}")
        digest = record_digest(record)
        if record.get("record_sha256") != digest:
            raise SeriesError(f"{where}: record_sha256 does not match its content")
        previous = digest
    return records


def append_ledger(artifacts: Path, event: str, **fields: Any) -> dict[str, Any]:
    """Append one chained record. The ledger is only ever opened for append."""
    records = verify_ledger(artifacts)
    record: dict[str, Any] = {
        "schema": LEDGER_SCHEMA,
        "seq": len(records),
        "prev_record_sha256": records[-1]["record_sha256"] if records else "",
        "event": event,
        "utc": datetime.now(UTC).isoformat(),
        "boot_id": boot_id(),
        **fields,
    }
    record["record_sha256"] = record_digest(record)
    path = ledger_path(artifacts)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    return record


def attempts_for_round(records: Sequence[dict[str, Any]], run_id: str) -> list[dict[str, Any]]:
    return [r for r in records if r.get("run_id") == run_id and r.get("event") == "attempt-started"]


def open_attempt(records: Sequence[dict[str, Any]], run_id: str) -> dict[str, Any] | None:
    """The last attempt of this round that never reached a terminal event."""
    terminal = {
        r.get("attempt_id")
        for r in records
        if r.get("event") in {"attempt-completed", "attempt-quarantined"}
    }
    started = [r for r in attempts_for_round(records, run_id) if r.get("attempt_id") not in terminal]
    return started[-1] if started else None


def assert_retry_allowed(artifacts: Path, run_id: str) -> list[dict[str, Any]]:
    """A round may only be re-attempted after a quarantined infrastructure failure."""
    records = verify_ledger(artifacts)
    previous = attempts_for_round(records, run_id)
    if len(previous) >= MAX_ATTEMPTS_PER_ROUND:
        raise SeriesError(
            f"{run_id} already has {len(previous)} attempts "
            f"(limit {MAX_ATTEMPTS_PER_ROUND}); the frozen retry policy stops here"
        )
    still_open = open_attempt(records, run_id)
    if still_open is not None:
        raise SeriesError(
            f"{run_id} has an unresolved attempt {still_open['attempt_id']}; "
            f"run `recover --round {run_id} --reason <infrastructure-reason>` first"
        )
    return records


def write_attempt_record(
    path: Path, attempt_id: str, run_id: str, arm: str, state: dict[str, Any], *, formal: bool
) -> dict[str, Any]:
    """Bind this execution to its round, host and frozen state before it runs."""
    record = {
        "schema": ATTEMPT_SCHEMA,
        "attempt_id": attempt_id,
        "run_id": run_id,
        "arm": arm,
        "formal": formal,
        "started_at": datetime.now(UTC).isoformat(),
        "boot_id": boot_id(),
        "pid": os.getpid(),
        "state": state,
    }
    path.write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
    return record


def read_attempt_record(path: Path) -> dict[str, Any]:
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SeriesError(f"{path} is not a readable attempt record: {error}") from None
    if record.get("schema") != ATTEMPT_SCHEMA or not record.get("attempt_id"):
        raise SeriesError(f"{path} is not a valid attempt record")
    return record


def process_is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


# --------------------------------------------------------------------------- #
# quarantine: what happens to an attempt that died
# --------------------------------------------------------------------------- #
def quarantine_dir(artifacts: Path, run_id: str, attempt_id: str) -> Path:
    return artifacts / "quarantine" / run_id / attempt_id


def quarantine_sources(artifacts: Path, run_id: str) -> list[tuple[str, Path, Path]]:
    """The two top-level paths an attempt owns, moved whole and never opened.

    Each keeps its position relative to the artifacts root inside quarantine, so
    a quarantined attempt is readable with the same layout as a live round.
    """
    paths = round_paths(artifacts, run_id)
    return [
        ("run_dir", paths["run_dir"], Path("runs") / run_id),
        ("staging", paths["staging"], Path("orchestration") / run_id),
    ]


def recover_round(
    artifacts: Path,
    run_id: str,
    *,
    reason: str,
    expected_ids: Collection[str] | None = None,
    alive: Callable[[int], bool] = process_is_alive,
) -> dict[str, Any]:
    """Quarantine a dead attempt so its round id is free again. Re-runnable.

    Every move is a rename within the artifacts root, so it is atomic and the
    quarantined bytes stay inside the canonical root next to the rounds they
    failed to produce. The state file is written before the first move, so a
    host restart in the middle of quarantining leaves a resumable state rather
    than half a round in two places.
    """
    if reason not in INFRASTRUCTURE_ABORT_REASONS:
        raise SeriesError(
            f"reason {reason!r} is not one of the frozen infrastructure reasons "
            f"{INFRASTRUCTURE_ABORT_REASONS}: rounds are never retried for any other cause"
        )
    arm = arm_for_run_id(run_id)
    records = verify_ledger(artifacts)
    if round_is_complete(artifacts, run_id, expected_ids=expected_ids):
        raise SeriesError(f"{run_id} is archived and valid; there is nothing to recover")

    attempt = open_attempt(records, run_id)
    if attempt is None:
        raise SeriesError(f"{run_id} has no unresolved attempt in {ledger_path(artifacts)}")
    attempt_id = attempt["attempt_id"]
    if attempt.get("boot_id") == boot_id() and alive(int(attempt.get("pid", -1))):
        raise SeriesError(
            f"attempt {attempt_id} is still running as pid {attempt.get('pid')}; "
            "refusing to quarantine a live round"
        )

    destination = quarantine_dir(artifacts, run_id, attempt_id)
    destination.mkdir(parents=True, exist_ok=True)
    state_path = destination / QUARANTINE_STATE
    state = {
        "schema": "skillguard/s3-quarantine/1",
        "attempt_id": attempt_id,
        "run_id": run_id,
        "arm": arm,
        "reason": reason,
        "status": "in-progress",
        "started_at": datetime.now(UTC).isoformat(),
        "sources": {
            name: str(path) for name, path, _ in quarantine_sources(artifacts, run_id)
        },
        "moved": [],
    }
    if state_path.is_file():
        state = {**state, **json.loads(state_path.read_text(encoding="utf-8"))}
        state["status"] = "in-progress"
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")

    for name, source, relative in quarantine_sources(artifacts, run_id):
        target = destination / relative
        if source.exists() and target.exists():
            raise SeriesError(
                f"{source} and {target} both exist: a previous quarantine of "
                f"{attempt_id} was interrupted mid-move and must be inspected by hand"
            )
        if source.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            os.rename(source, target)
        if name not in state["moved"]:
            state["moved"].append(name)
        state_path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")

    leftovers = conflicting_paths(artifacts, [run_id])
    if leftovers:
        raise SeriesError(
            f"{run_id} still has artifacts in the root after quarantine: {leftovers}"
        )

    lines = [
        line
        for line in hash_tree(destination)
        if not line.endswith(f"  {QUARANTINE_HASHES}") and not line.endswith(f"  {QUARANTINE_STATE}")
    ]
    (destination / QUARANTINE_HASHES).write_text("\n".join(lines) + "\n", encoding="utf-8")
    state["status"] = "complete"
    state["completed_at"] = datetime.now(UTC).isoformat()
    state["file_count"] = len(lines)
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")

    already = any(
        r.get("event") == "attempt-quarantined" and r.get("attempt_id") == attempt_id
        for r in records
    )
    if not already:
        append_ledger(
            artifacts,
            "attempt-quarantined",
            attempt_id=attempt_id,
            run_id=run_id,
            arm=arm,
            reason=reason,
            quarantine_path=str(destination),
            file_count=len(lines),
            quarantine_hashes_sha256=hashlib.sha256(
                (destination / QUARANTINE_HASHES).read_bytes()
            ).hexdigest(),
            status="engineering-only / excluded from performance analysis",
        )
    return state


# --------------------------------------------------------------------------- #
# broker
# --------------------------------------------------------------------------- #
def wait_for_broker_ready(
    probe: Callable[[], bool],
    *,
    timeout: float = BROKER_READY_TIMEOUT,
    interval: float = 0.5,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], float] = time.monotonic,
) -> float:
    """Block until the broker accepts connections; never let sample 1 race it."""
    deadline = now() + timeout
    attempts = 0
    while True:
        attempts += 1
        if probe():
            return now()
        if now() >= deadline:
            raise SeriesError(
                f"broker did not accept connections within {timeout:g}s "
                f"({attempts} probes); refusing to start the round"
            )
        sleep(interval)


def docker_probe(container: str) -> Callable[[], bool]:
    def probe() -> bool:
        result = subprocess.run(
            [
                "docker",
                "exec",
                container,
                "python",
                "-c",
                f"import socket;socket.create_connection(('127.0.0.1',{BROKER_PORT}),1)",
            ],
            capture_output=True,
            check=False,
        )
        return result.returncode == 0
    return probe


# --------------------------------------------------------------------------- #
# round completeness and ordering
# --------------------------------------------------------------------------- #
REQUIRED_ORCHESTRATION_ARTIFACTS = {
    "agent": (
        "preflight-receipt.json",
        "preflight.log",
        "broker-events.jsonl",
        "stdout.log",
        "round-state.json",
        ATTEMPT_FILE,
    ),
    "legacy": (
        "stdout.log",
        "round-state.json",
        "agent-provenance-not-applicable.json",
        ATTEMPT_FILE,
    ),
}
ABORT_MARKER = "ROUND-ABORTED.json"
NOT_APPLICABLE_RECORD = {
    "schema": "skillguard/s3-agent-provenance-not-applicable/1",
    "reason": (
        "legacy_sandbox rounds run no OpenCode agent, so no preflight receipt, "
        "runner image attestation or broker event log exists for this round"
    ),
    "preflight-receipt.json": "not-applicable",
    "preflight.log": "not-applicable",
    "broker-events.jsonl": "not-applicable",
}


def _validate_run_outputs(
    run_dir: Path, expected_ids: Collection[str] | None
) -> list[str]:
    """The parts of a round that run_benchmark itself produces."""
    problems: list[str] = []
    sample_dir = run_dir / "samples"
    samples = sorted(sample_dir.glob("*.json")) if sample_dir.is_dir() else []
    if len(samples) != EXPECTED_SAMPLES:
        problems.append(f"{len(samples)} sample records, expected {EXPECTED_SAMPLES}")
    unreadable = []
    for path in samples:
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            unreadable.append(path.name)
    if unreadable:
        problems.append(f"unparseable sample records: {sorted(unreadable)[:5]}")
    if expected_ids is not None:
        found = {path.stem for path in samples}
        missing, unexpected = set(expected_ids) - found, found - set(expected_ids)
        if missing or unexpected:
            problems.append(
                f"sample ids do not match the frozen split "
                f"(missing {sorted(missing)[:5]}, unexpected {sorted(unexpected)[:5]})"
            )

    config_path = run_dir / "config.json"
    if not config_path.is_file():
        problems.append("missing config.json")
    else:
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            problems.append("config.json is unreadable")
            config = {}
        if not config.get("utc_finished_at"):
            problems.append("config.json has no utc_finished_at marker")
        if config.get("expected_sample_count") != EXPECTED_SAMPLES:
            problems.append(f"config expected_sample_count={config.get('expected_sample_count')}")
    for name in ("summary.json", "summary.md", "content-tree-manifest.json"):
        if not (run_dir / name).is_file():
            problems.append(f"missing {name}")
    return problems


def validate_round_output_before_archive(
    artifacts: Path,
    run_id: str,
    arm: str,
    *,
    expected_ids: Collection[str] | None = None,
) -> None:
    """Accept a finished child process only if it produced a whole round.

    run_benchmark also returns 0 after an interrupt, so exit code 0 is not
    evidence that all 165 samples ran. Orchestration artifacts may still be in
    staging at this point; archiving happens after this passes.
    """
    paths = round_paths(artifacts, run_id)
    run_dir, staging = paths["run_dir"], paths["staging"]
    if not run_dir.is_dir():
        raise SeriesError(f"{run_id}: {run_dir} was never created")
    problems = _validate_run_outputs(run_dir, expected_ids)
    for name in REQUIRED_ORCHESTRATION_ARTIFACTS[arm]:
        if not (staging / name).is_file() and not (run_dir / "orchestration" / name).is_file():
            problems.append(f"missing orchestration artifact {name}")
    if problems:
        raise SeriesError(f"{run_id} is not a complete round:\n  " + "\n  ".join(problems))


def validate_archived_round(
    artifacts: Path,
    run_id: str,
    arm: str,
    *,
    expected_ids: Collection[str] | None = None,
) -> None:
    """Accept a round as done only if it is archived, attested and unmodified.

    This is the predicate recovery and ordering use: looking finished is not
    enough, the round must carry a hash manifest that still matches its tree.
    """
    paths = round_paths(artifacts, run_id)
    run_dir, staging = paths["run_dir"], paths["staging"]
    if not run_dir.is_dir():
        raise SeriesError(f"{run_id}: {run_dir} was never created")
    problems = _validate_run_outputs(run_dir, expected_ids)

    for marker in (run_dir / ABORT_MARKER, staging / ABORT_MARKER):
        if marker.exists():
            problems.append(f"{ABORT_MARKER} present: the round was aborted")
    if staging.exists():
        problems.append(f"orchestration staging {staging} still exists; round was not archived")

    archived = run_dir / "orchestration"
    for name in REQUIRED_ORCHESTRATION_ARTIFACTS[arm]:
        if not (archived / name).is_file():
            problems.append(f"orchestration artifact {name} is not archived")

    # The archived round has to point back at the one execution that produced
    # it, or a reused round id could no longer be traced to a single attempt.
    if (archived / ATTEMPT_FILE).is_file():
        try:
            attempt = read_attempt_record(archived / ATTEMPT_FILE)
        except SeriesError as error:
            problems.append(str(error))
        else:
            if attempt["run_id"] != run_id:
                problems.append(
                    f"{ATTEMPT_FILE} belongs to {attempt['run_id']}, not {run_id}"
                )

    manifest = run_dir / "hashes.sha256"
    if not manifest.is_file():
        problems.append("missing hashes.sha256")
    else:
        recorded = dict(
            reversed(line.split("  ", 1))
            for line in manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
        current = dict(reversed(line.split("  ", 1)) for line in round_hash_lines(run_dir))
        for name in sorted(set(recorded) | set(current)):
            if name not in recorded:
                problems.append(f"{name} is not covered by hashes.sha256")
            elif name not in current:
                problems.append(f"{name} is in hashes.sha256 but missing from the round")
            elif recorded[name] != current[name]:
                problems.append(f"{name} was modified after archiving")

    if problems:
        raise SeriesError(f"{run_id} is not a complete archived round:\n  " + "\n  ".join(problems))


def round_is_complete(
    artifacts: Path, run_id: str, *, expected_ids: Collection[str] | None = None
) -> bool:
    try:
        validate_archived_round(
            artifacts, run_id, arm_for_run_id(run_id), expected_ids=expected_ids
        )
    except SeriesError:
        return False
    return True


def assert_round_is_next(
    artifacts: Path, run_id: str, *, expected_ids: Collection[str] | None = None
) -> None:
    """Enforce L1 -> A1 -> L2 -> A2 -> L3 -> A3 at run time, not just in a constant."""
    arm_for_run_id(run_id)
    index = SERIES.index(run_id)
    incomplete = [
        rid
        for rid in SERIES[:index]
        if not round_is_complete(artifacts, rid, expected_ids=expected_ids)
    ]
    if incomplete:
        raise SeriesError(
            f"{run_id} cannot start: earlier rounds are not complete: {incomplete}"
        )
    started_later = [
        rid for rid in SERIES[index + 1:] if conflicting_paths(artifacts, [rid])
    ]
    if started_later:
        raise SeriesError(
            f"{run_id} cannot start: later rounds already have artifacts: {started_later}"
        )


def verify_ledger_matches_rounds(
    artifacts: Path, *, expected_ids: Collection[str] | None = None
) -> list[dict[str, Any]]:
    """Every archived round must be traceable to exactly one completed attempt.

    The round id says where a round sits in the protocol; only the ledger says
    which execution produced the archived bytes, so the two are cross-checked
    before anything else runs.
    """
    records = verify_ledger(artifacts)
    problems: list[str] = []
    for run_id in SERIES:
        archived = round_is_complete(artifacts, run_id, expected_ids=expected_ids)
        completed = [
            r for r in records
            if r.get("run_id") == run_id and r.get("event") == "attempt-completed"
        ]
        if archived and not completed:
            problems.append(f"{run_id} is archived but the ledger records no completed attempt")
        if len(completed) > 1:
            problems.append(
                f"{run_id} has {len(completed)} completed attempts; "
                "exactly one execution may be canonical"
            )
        if not archived and completed:
            problems.append(
                f"{run_id} has a completed attempt in the ledger but is not archived and valid"
            )
        if archived and completed:
            attempt = read_attempt_record(
                round_paths(artifacts, run_id)["run_dir"] / "orchestration" / ATTEMPT_FILE
            )
            if attempt["attempt_id"] != completed[0].get("attempt_id"):
                problems.append(
                    f"{run_id} archives attempt {attempt['attempt_id']} but the ledger "
                    f"marks {completed[0].get('attempt_id')} as canonical"
                )
    if problems:
        raise SeriesError("attempt ledger disagrees with the artifacts:\n  " + "\n  ".join(problems))
    return records


def remaining_rounds(
    artifacts: Path, *, expected_ids: Collection[str] | None = None
) -> list[str]:
    """The frozen suffix that still has to run, starting at the first incomplete round."""
    complete_prefix = 0
    for run_id in SERIES:
        if not round_is_complete(artifacts, run_id, expected_ids=expected_ids):
            break
        complete_prefix += 1
    return list(SERIES[complete_prefix:])


# --------------------------------------------------------------------------- #
# archiving
# --------------------------------------------------------------------------- #
def hash_tree(root: Path) -> list[str]:
    lines = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(root).as_posix()}")
    return lines


def round_hash_lines(run_dir: Path) -> list[str]:
    """Everything the round's hash manifest covers: itself is the only exclusion."""
    return [line for line in hash_tree(run_dir) if not line.endswith("  hashes.sha256")]


def archive_round(artifacts: Path, run_id: str, arm: str) -> Path:
    """Move every orchestration artifact of the round into the run directory.

    The hash manifest then covers the whole round: raw records, run config and
    every artifact that attests how the round was produced. Artifacts required
    for the arm must be present; the legacy arm carries an explicit
    not-applicable record instead of silently missing agent provenance.
    """
    paths = round_paths(artifacts, run_id)
    run_dir, staging = paths["run_dir"], paths["staging"]
    if not run_dir.is_dir():
        raise SeriesError(f"{run_dir} was never created; nothing to archive")
    destination = run_dir / "orchestration"
    destination.mkdir(exist_ok=True)
    for source in sorted(staging.iterdir()) if staging.is_dir() else []:
        if source.is_file():
            shutil.move(str(source), destination / source.name)
    missing = [
        name
        for name in REQUIRED_ORCHESTRATION_ARTIFACTS[arm]
        if not (destination / name).is_file()
    ]
    if missing:
        raise SeriesError(f"{run_id}: {arm} round is missing orchestration artifacts {missing}")
    manifest = run_dir / "hashes.sha256"
    manifest.write_text("\n".join(round_hash_lines(run_dir)) + "\n", encoding="utf-8")
    with contextlib.suppress(OSError):
        staging.rmdir()
    return manifest


def record_attempt_abort(
    artifacts: Path, attempt_id: str, run_id: str, arm: str, reason: str, *, formal: bool
) -> None:
    """Note in the ledger that this execution ended badly.

    An aborted attempt stays unresolved on purpose: only `recover` with a frozen
    infrastructure reason may release the round id, so a round that failed for
    any other cause stops the series instead of quietly running again.
    """
    if not formal:
        return
    with contextlib.suppress(OSError, SeriesError):
        append_ledger(
            artifacts,
            "attempt-aborted",
            attempt_id=attempt_id,
            run_id=run_id,
            arm=arm,
            reason=reason,
        )


def mark_round_aborted(artifacts: Path, run_id: str, reason: str) -> Path:
    """Record the abort next to the artifacts and keep everything it produced."""
    paths = round_paths(artifacts, run_id)
    target = paths["run_dir"] if paths["run_dir"].is_dir() else paths["staging"]
    target.mkdir(parents=True, exist_ok=True)
    marker = target / ABORT_MARKER
    marker.write_text(
        json.dumps(
            {
                "run_id": run_id,
                "aborted_at": datetime.now(UTC).isoformat(),
                "reason": reason,
                "status": "engineering-only / excluded from performance analysis",
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return marker


# --------------------------------------------------------------------------- #
# running a round
# --------------------------------------------------------------------------- #
def benchmark_command(
    run_id: str,
    arm: str,
    dataset: Path,
    artifacts: Path,
    *,
    extra: Sequence[str] = (),
) -> list[str]:
    input_price, cached_price, output_price = PRICING
    return [
        sys.executable,
        str(REPO / "scripts" / "run_benchmark.py"),
        "--root", str(dataset),
        "--split-file", str(SPLIT_FILE),
        "--mode", "deep",
        "--use-llm",
        "--no-cache",
        "--seed", "42",
        "--concurrency", "1",
        "--run-id", run_id,
        "--out-dir", str(artifacts / "runs"),
        "--input-price-per-million", input_price,
        "--cached-input-price-per-million", cached_price,
        "--output-price-per-million", output_price,
        "--max-requests-per-sample", str(BUDGETS["max_requests_per_sample"]),
        "--max-input-tokens-per-sample", str(BUDGETS["max_input_tokens_per_sample"]),
        "--max-output-tokens-per-sample", str(BUDGETS["max_output_tokens_per_sample"]),
        "--max-body-bytes-per-sample", str(BUDGETS["max_body_bytes_per_sample"]),
        "--max-wall-seconds-per-sample", str(int(BUDGETS["max_wall_seconds_per_sample"])),
        "--dynamic-executor",
        "legacy_sandbox" if arm == "legacy" else "agent_opencode",
        *extra,
    ]


def llm_env(api_key: str) -> dict[str, str]:
    env = {
        "SKILLGUARD_PROVIDER": "dashscope",
        "SKILLGUARD_BASE_URL": BASE_URL,
        "SKILLGUARD_MODEL": MODEL,
        "DASHSCOPE_API_KEY": api_key,
        "SKILLGUARD_JUDGE_BASE_URL": BASE_URL,
        "SKILLGUARD_JUDGE_MODEL": MODEL,
        "SKILLGUARD_JUDGE_API_KEY": api_key,
    }
    if THINKING_MODE != "default":
        env["SKILLGUARD_ENABLE_THINKING"] = "1" if THINKING_MODE == "enabled" else "0"
    return env


def child_env(
    environ: dict[str, str], api_key: str, *, extra: dict[str, str] | None = None
) -> dict[str, str]:
    """Build the child environment from scratch, never inheriting audit knobs.

    Every SKILLGUARD_* variable is dropped first, so a value left in the host
    shell (notably SKILLGUARD_ENABLE_THINKING, which changes model behaviour)
    cannot alter a formal round. Whatever the protocol freezes is then set
    explicitly; "default" thinking mode means the variable stays unset.
    """
    base = {
        key: value
        for key, value in environ.items()
        if not key.startswith("SKILLGUARD_") and key not in {"DEEPSEEK_API_KEY"}
    }
    return {**base, **llm_env(api_key), **(extra or {})}


def agent_env(state: dict[str, Any], container: str, broker_log: Path, token: str) -> dict[str, str]:
    return {
        "SKILLGUARD_ENABLE_STRACE": "1",
        "SKILLGUARD_BROKER_URL": f"http://{container}:{BROKER_PORT}/v1",
        "SKILLGUARD_BROKER_TOKEN": token,
        "SKILLGUARD_BROKER_CONTAINER": container,
        "SKILLGUARD_BROKER_LOG": str(broker_log),
        "SKILLGUARD_AGENT_RUNTIME_VERSION": state["agent_runtime_version"],
        "SKILLGUARD_RUNNER_IMAGE": state["runner_image"],
        "SKILLGUARD_RUNNER_IMAGE_DIGEST": state["runner_image_digest"],
        "SKILLGUARD_BROKER_CONFIG_HASH": state["broker_config_hash"],
        "SKILLGUARD_BROKER_LIMITS_HASH": state["broker_limits_hash"],
    }


def start_broker(state: dict[str, Any], container: str, broker_log: Path, token: str, api_key: str) -> None:
    broker_log.parent.mkdir(parents=True, exist_ok=True)
    broker_log.touch()
    broker_log.chmod(0o666)
    subprocess.run(["docker", "rm", "-f", container], capture_output=True, check=False)
    limits = state["budgets"]
    subprocess.run(
        [
            "docker", "run", "-d", "--name", container, "--entrypoint", "python",
            "-v", f"{REPO / BROKER_SCRIPT}:/s2_model_broker.py:ro",
            "-v", f"{broker_log}:/broker-events.jsonl:rw",
            "-e", f"S2_BROKER_TOKEN={token}",
            "-e", f"DASHSCOPE_API_KEY={api_key}",
            "-e", f"S2_ALLOWED_MODEL={state['model']}",
            "-e", "S2_BROKER_LOG=/broker-events.jsonl",
            "-e", f"S2_BROKER_LIMITS_HASH={state['broker_limits_hash']}",
            "-e", f"S2_MAX_REQUESTS_PER_SAMPLE={limits['max_requests_per_sample']}",
            "-e", f"S2_MAX_INPUT_TOKENS_PER_SAMPLE={limits['max_input_tokens_per_sample']}",
            "-e", f"S2_MAX_OUTPUT_TOKENS_PER_SAMPLE={limits['max_output_tokens_per_sample']}",
            "-e", f"S2_MAX_REQUEST_BYTES_PER_SAMPLE={limits['max_body_bytes_per_sample']}",
            "-e", f"S2_MAX_WALL_SECONDS_PER_SAMPLE={int(limits['max_wall_seconds_per_sample'])}",
            state["runner_image"], "/s2_model_broker.py",
        ],
        check=True,
        capture_output=True,
    )


def run_round(
    run_id: str,
    *,
    dataset: Path,
    artifacts: Path,
    manifest: dict[str, Any],
    api_key: str,
    extra: Sequence[str] = (),
    formal: bool = True,
) -> int:
    if formal and extra:
        raise SeriesError(
            f"formal round {run_id} rejects extra benchmark arguments {list(extra)}: "
            "the protocol is frozen in scripts/s3_orchestrate.py"
        )
    arm = arm_for_run_id(run_id) if formal else ("legacy" if "legacy" in run_id else "agent")
    expected_ids = split_sample_ids(dataset) if formal else None
    state = collect_state(dataset)
    verify_state_matches(manifest, state)
    verify_documented_hashes(state, documented_hashes((REPO / PROTOCOL_FILE).read_text("utf-8")))

    paths = round_paths(artifacts, run_id)
    assert_series_writes_nothing_existing(artifacts, [run_id])
    if formal:
        assert_round_is_next(artifacts, run_id, expected_ids=expected_ids)
        assert_retry_allowed(artifacts, run_id)
    attempt_id = new_attempt_id(run_id)
    paths["staging"].mkdir(parents=True)
    attempt = write_attempt_record(
        paths["attempt"], attempt_id, run_id, arm, state, formal=formal
    )
    if formal:
        append_ledger(
            artifacts,
            "attempt-started",
            attempt_id=attempt_id,
            run_id=run_id,
            arm=arm,
            pid=attempt["pid"],
            commit_sha=state["commit_sha"],
            runner_image_digest=state["runner_image_digest"],
            content_tree_sha256=state["content_tree_sha256"],
            protocol_sha256=state["protocol_sha256"],
            working_tree_dirty=state["working_tree_dirty"],
        )
    paths["state"].write_text(
        json.dumps(
            {
                "run_id": run_id,
                "attempt_id": attempt_id,
                "arm": arm,
                "formal": formal,
                "state": state,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    if arm == "legacy":
        (paths["staging"] / "agent-provenance-not-applicable.json").write_text(
            json.dumps({**NOT_APPLICABLE_RECORD, "run_id": run_id}, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    env = child_env(dict(os.environ), api_key)
    command = benchmark_command(run_id, arm, dataset, artifacts, extra=extra)
    container = f"sg-s2-broker-{run_id}"
    try:
        if arm == "agent":
            # Receipts expire after 24h and the series is longer, so each agent
            # round attests the frozen image with its own fresh receipt.
            with paths["preflight_log"].open("w", encoding="utf-8") as log:
                subprocess.run(
                    [sys.executable, str(REPO / "scripts" / "s2_executor_preflight.py"),
                     "--receipt", str(paths["receipt"])],
                    check=True, cwd=REPO, stdout=log, stderr=subprocess.STDOUT,
                    env={**env, "SKILLGUARD_PREFLIGHT_IMAGE": state["runner_image"]},
                )
            token = secrets.token_urlsafe(24)
            start_broker(state, container, paths["broker_log"], token, api_key)
            wait_for_broker_ready(docker_probe(container))
            env = child_env(
                dict(os.environ),
                api_key,
                extra=agent_env(state, container, paths["broker_log"], token),
            )
            command += ["--preflight-receipt", str(paths["receipt"])]
        with paths["stdout_log"].open("w", encoding="utf-8") as log:
            code = subprocess.run(command, cwd=REPO, env=env, stdout=log,
                                  stderr=subprocess.STDOUT, check=False).returncode
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True, check=False)

    # A zero exit code is not enough: run_benchmark also returns 0 after an
    # interrupt, leaving a partial run behind. Validate before archiving, and let
    # both failures stop the series instead of being swallowed.
    if code != 0:
        mark_round_aborted(artifacts, run_id, f"run_benchmark exited {code}")
        record_attempt_abort(artifacts, attempt_id, run_id, arm, f"run_benchmark exited {code}",
                             formal=formal)
        raise SeriesError(f"{run_id}: run_benchmark exited {code}; round aborted")
    try:
        if formal:
            validate_round_output_before_archive(
                artifacts, run_id, arm, expected_ids=expected_ids
            )
        manifest_path = archive_round(artifacts, run_id, arm)
        if formal:
            validate_archived_round(artifacts, run_id, arm, expected_ids=expected_ids)
            append_ledger(
                artifacts,
                "attempt-completed",
                attempt_id=attempt_id,
                run_id=run_id,
                arm=arm,
                hashes_sha256=hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
                status="canonical: passed the archived-round validator",
            )
    except Exception as error:  # marker is best effort; the error is always re-raised
        with contextlib.suppress(OSError):
            mark_round_aborted(artifacts, run_id, f"{type(error).__name__}: {error}")
        record_attempt_abort(artifacts, attempt_id, run_id, arm,
                             f"{type(error).__name__}: {error}", formal=formal)
        raise
    return code


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "run", "smoke", "recover", "ledger"))
    parser.add_argument("--round", dest="round_id")
    parser.add_argument("--arm", choices=("legacy", "agent"))
    parser.add_argument("--reason", choices=INFRASTRUCTURE_ABORT_REASONS)
    parser.add_argument("--samples", type=int, default=2)
    parser.add_argument("--dataset", type=Path, default=Path.home() / "datasets/malskillbench")
    parser.add_argument("--artifacts", type=Path, default=Path.home() / "s2-artifacts")
    args = parser.parse_args(argv)

    if args.command == "ledger":
        for record in verify_ledger(args.artifacts):
            print(json.dumps(record, sort_keys=True))
        print(f"\nledger verified: {ledger_path(args.artifacts)}")
        return 0

    if args.command == "recover":
        if not args.round_id or not args.reason:
            raise SeriesError("recover requires --round and --reason")
        state = recover_round(
            args.artifacts,
            args.round_id,
            reason=args.reason,
            expected_ids=split_sample_ids(args.dataset),
        )
        print(json.dumps(state, indent=2, sort_keys=True))
        return 0

    api_key = os.environ.get("DASHSCOPE_API_KEY", "")
    if not api_key:
        raise SeriesError("DASHSCOPE_API_KEY is required")

    state = collect_state(args.dataset)
    verify_documented_hashes(state, documented_hashes((REPO / PROTOCOL_FILE).read_text("utf-8")))
    if state["working_tree_dirty"]:
        raise SeriesError("working tree is dirty; commit before running the series")

    if args.command == "smoke":
        if not args.arm:
            raise SeriesError("smoke requires --arm")
        run_id = f"smoke-{args.arm}-{datetime.now(UTC):%Y%m%dT%H%M%SZ}"
        manifest = build_series_manifest(state, [run_id])
        return run_round(run_id, dataset=args.dataset, artifacts=args.artifacts,
                         manifest=manifest, api_key=api_key, formal=False,
                         extra=["--stop-after", str(args.samples)])

    # Only the frozen suffix that still has to run; a completed prefix is left
    # untouched, and any gap or out-of-order request is rejected below.
    expected_ids = split_sample_ids(args.dataset)
    verify_ledger_matches_rounds(args.artifacts, expected_ids=expected_ids)
    planned = remaining_rounds(args.artifacts, expected_ids=expected_ids)
    if args.round_id:
        assert_round_is_next(args.artifacts, args.round_id, expected_ids=expected_ids)
        planned = [args.round_id]
    for run_id in planned:
        assert_series_writes_nothing_existing(args.artifacts, [run_id])
    manifest = load_or_create_series_manifest(
        args.artifacts / "s3-series-manifest.json", state
    )

    if args.command == "plan":
        print(json.dumps(manifest, indent=2, sort_keys=True))
        print(f"\nplanned rounds: {', '.join(planned) or '(series already complete)'}")
        print(f"attempts recorded: {len(verify_ledger(args.artifacts))}")
        return 0

    for run_id in planned:
        started = datetime.now(UTC).isoformat()
        print(f"=== {run_id} start {started}", flush=True)
        code = run_round(run_id, dataset=args.dataset, artifacts=args.artifacts,
                         manifest=manifest, api_key=api_key)
        print(f"=== {run_id} exit {code} {datetime.now(UTC).isoformat()}", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SeriesError as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(2) from None
