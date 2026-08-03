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
WATCHER_IMAGE = "python:3.11-slim"
SPLIT_FILE = Path("benchmarks/splits/noise.json")
PROTOCOL_FILE = Path("benchmarks/protocols/s3-noise165.md")
BROKER_SCRIPT = Path("scripts/s2_model_broker.py")
DOCKERFILE = Path("docker/s2-runner/Dockerfile")
AGENT_RUNTIME_VERSION = "opencode-1.18.10"
# Frozen to the explicit snapshot published on 2026-08-01; the rolling alias
# "deepseek-v4-flash" is not bound to it and must not be used for formal runs.
MODEL = "deepseek-v4-flash-0731"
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
CONSECUTIVE_HOST_FAILURES = 2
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
        "watcher_image_digest": image_id(WATCHER_IMAGE),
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
    "Watcher image digest": "watcher_image_digest",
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
LEDGER_DIR = "attempts"
LEDGER_HEAD = "HEAD.json"
LEDGER_SCHEMA = "skillguard/s3-attempt-ledger/2"
LEDGER_HEAD_SCHEMA = "skillguard/s3-attempt-ledger-head/1"
GENESIS_SEQ = -1
EVIDENCE_SCHEMA = "skillguard/s3-infrastructure-evidence/1"
EVIDENCE_FIELDS = ("schema", "reason", "observed_at", "host_id", "source", "observations")
QUARANTINE_STATE = "quarantine-state.json"
QUARANTINE_HASHES = "quarantine-hashes.sha256"
QUARANTINE_EVIDENCE = "infrastructure-evidence.json"
TERMINAL_EVENTS = frozenset({"attempt-completed", "attempt-quarantined"})


def boot_id() -> str:
    """Which boot of the host this is; a restart is visible as a new value."""
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"


def host_id() -> str:
    """Which machine this is, stable across reboots; a migration changes it."""
    for candidate in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        try:
            value = candidate.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if value:
            return value
    return "unknown"


def new_attempt_id(run_id: str, *, now: Callable[[], datetime] = lambda: datetime.now(UTC)) -> str:
    """Globally unique id for one execution of a frozen round id."""
    return f"{run_id}-att-{now():%Y%m%dT%H%M%SZ}-{secrets.token_hex(4)}"


def ledger_path(artifacts: Path) -> Path:
    return artifacts / LEDGER_DIR


def ledger_head_path(artifacts: Path) -> Path:
    return ledger_path(artifacts) / LEDGER_HEAD


def ledger_event_path(artifacts: Path, seq: int) -> Path:
    return ledger_path(artifacts) / f"{seq:06d}.json"


def write_atomic(path: Path, text: str) -> None:
    """Publish a file in one step, so a host stop can never expose half of it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def record_digest(record: dict[str, Any]) -> str:
    payload = {key: value for key, value in record.items() if key != "record_sha256"}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def read_ledger(artifacts: Path) -> list[dict[str, Any]]:
    """Every published event, in sequence order. Unpublished temporaries are ignored."""
    directory = ledger_path(artifacts)
    if not directory.is_dir():
        return []
    records = []
    for path in sorted(directory.glob("[0-9]*.json")):
        try:
            records.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError) as error:
            raise SeriesError(f"{path} is not a readable ledger event: {error}") from None
    return records


def read_ledger_head(artifacts: Path) -> dict[str, Any] | None:
    path = ledger_head_path(artifacts)
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SeriesError(f"{path} is not a readable ledger head: {error}") from None


def verify_ledger(artifacts: Path) -> list[dict[str, Any]]:
    """Fail closed on a ledger that was edited, reordered or truncated.

    Every event is an immutable file published by atomic rename, so a host stop
    can leave an unpublished temporary but never a torn event. Each event chains
    to the digest of the previous one, and the separately anchored head names the
    latest sequence number: a rewritten event breaks the chain, a removed event
    breaks contiguity, and a removed *last* event is caught by the head, which
    the chain alone could not detect. The head is allowed to lag by exactly one
    event, the window between publishing an event and re-anchoring the head.
    """
    records = read_ledger(artifacts)
    previous = ""
    for index, record in enumerate(records):
        where = f"{ledger_event_path(artifacts, index)}"
        if record.get("schema") != LEDGER_SCHEMA:
            raise SeriesError(f"{where}: unexpected schema {record.get('schema')!r}")
        if record.get("seq") != index:
            raise SeriesError(f"{where}: seq is {record.get('seq')!r}, expected {index}")
        if record.get("prev_record_sha256") != previous:
            raise SeriesError(f"{where}: prev_record_sha256 does not chain to event {index - 1}")
        digest = record_digest(record)
        if record.get("record_sha256") != digest:
            raise SeriesError(f"{where}: record_sha256 does not match its content")
        previous = digest

    head = read_ledger_head(artifacts)
    if head is None:
        if records:
            raise SeriesError(f"{ledger_head_path(artifacts)} is missing but events exist")
        return records
    if head.get("schema") != LEDGER_HEAD_SCHEMA:
        raise SeriesError(
            f"{ledger_head_path(artifacts)}: unexpected schema {head.get('schema')!r}"
        )
    seq = head.get("seq")
    if not isinstance(seq, int) or seq < GENESIS_SEQ or seq >= len(records):
        raise SeriesError(
            f"{ledger_head_path(artifacts)} anchors event {seq} but the last published "
            f"event is {len(records) - 1}: the ledger tail was truncated"
        )
    if seq == GENESIS_SEQ:
        if head.get("record_sha256") != "":
            raise SeriesError(f"{ledger_head_path(artifacts)} is a genesis head with a digest")
    elif head.get("record_sha256") != records[seq]["record_sha256"]:
        raise SeriesError(f"{ledger_head_path(artifacts)} does not match event {seq}")
    if seq < len(records) - 2:
        raise SeriesError(
            f"{ledger_head_path(artifacts)} anchors event {seq} but {len(records) - 1} "
            "events are published; the head may lag by at most one"
        )
    return records


def anchor_ledger_head(artifacts: Path, seq: int, digest: str) -> None:
    write_atomic(
        ledger_head_path(artifacts),
        json.dumps(
            {"schema": LEDGER_HEAD_SCHEMA, "seq": seq, "record_sha256": digest},
            indent=2,
            sort_keys=True,
        ),
    )


def ensure_genesis_head(artifacts: Path) -> None:
    """Anchor an empty head before event 0, so its own crash window is repairable.

    Without it, a host stop between publishing the first event and writing the
    first head would leave one valid event and no head at all, which is
    indistinguishable from a deleted head and would block the root for good.
    With a genesis head in place, event 0 is just the ordinary one-event lag.
    """
    if read_ledger_head(artifacts) is None and not read_ledger(artifacts):
        anchor_ledger_head(artifacts, GENESIS_SEQ, "")


def repair_ledger_head(artifacts: Path) -> list[dict[str, Any]]:
    """Re-anchor a head that lags one event, the only crash window there is."""
    records = verify_ledger(artifacts)
    head = read_ledger_head(artifacts)
    if records and (head is None or head["seq"] != records[-1]["seq"]):
        anchor_ledger_head(artifacts, records[-1]["seq"], records[-1]["record_sha256"])
    return records


def append_ledger(artifacts: Path, event: str, **fields: Any) -> dict[str, Any]:
    """Publish one chained, immutable event and re-anchor the head."""
    ensure_genesis_head(artifacts)
    records = repair_ledger_head(artifacts)
    record: dict[str, Any] = {
        "schema": LEDGER_SCHEMA,
        "seq": len(records),
        "prev_record_sha256": records[-1]["record_sha256"] if records else "",
        "event": event,
        "utc": datetime.now(UTC).isoformat(),
        "boot_id": boot_id(),
        "host_id": host_id(),
        **fields,
    }
    record["record_sha256"] = record_digest(record)
    path = ledger_event_path(artifacts, record["seq"])
    if path.exists():
        raise SeriesError(f"{path} already exists; ledger events are immutable")
    write_atomic(path, json.dumps(record, indent=2, sort_keys=True))
    anchor_ledger_head(artifacts, record["seq"], record["record_sha256"])
    return record


def attempts_for_round(records: Sequence[dict[str, Any]], run_id: str) -> list[dict[str, Any]]:
    return [r for r in records if r.get("run_id") == run_id and r.get("event") == "attempt-started"]


def open_attempt(records: Sequence[dict[str, Any]], run_id: str) -> dict[str, Any] | None:
    """The last attempt of this round that never reached a terminal event."""
    terminal = {r.get("attempt_id") for r in records if r.get("event") in TERMINAL_EVENTS}
    started = [r for r in attempts_for_round(records, run_id) if r.get("attempt_id") not in terminal]
    return started[-1] if started else None


def events_for_attempt(
    records: Sequence[dict[str, Any]], attempt_id: str, event: str
) -> list[dict[str, Any]]:
    return [r for r in records if r.get("attempt_id") == attempt_id and r.get("event") == event]


def assert_retry_allowed(artifacts: Path, run_id: str) -> list[dict[str, Any]]:
    """A round may only be re-attempted after a quarantined infrastructure failure."""
    records = verify_ledger(artifacts)
    previous = attempts_for_round(records, run_id)
    if len(previous) >= MAX_ATTEMPTS_PER_ROUND:
        raise SeriesError(
            f"{run_id} already has {len(previous)} attempts "
            f"(limit {MAX_ATTEMPTS_PER_ROUND}); the frozen retry policy stops here, "
            "migrate the series to another host"
        )
    still_open = open_attempt(records, run_id)
    if still_open is not None:
        raise SeriesError(
            f"{run_id} has an unresolved attempt {still_open['attempt_id']}; "
            f"run `recover --round {run_id} --reason <infrastructure-reason>` first"
        )
    quarantined = [
        r for r in records if r.get("run_id") == run_id and r.get("event") == "attempt-quarantined"
    ]
    # the machine that lost the attempt, not the one that ran `recover` afterwards
    hosts = [r.get("attempt_host_id") for r in quarantined[-CONSECUTIVE_HOST_FAILURES:]]
    if len(hosts) >= CONSECUTIVE_HOST_FAILURES and len(set(hosts)) == 1 and hosts[0] == host_id():
        raise SeriesError(
            f"{run_id} lost {CONSECUTIVE_HOST_FAILURES} consecutive attempts on host "
            f"{hosts[0]}; the frozen migration condition requires another host before "
            "this round runs again"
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
        "host_id": host_id(),
        "pid": os.getpid(),
        "state": state,
    }
    write_atomic(path, json.dumps(record, indent=2, sort_keys=True))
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


def load_infrastructure_evidence(path: Path | None, reason: str) -> dict[str, Any]:
    """An independently recorded diagnostic, hashed into the ledger as filed.

    The command cannot observe a disk or a daemon failing after the fact, so it
    checks what it can: that a diagnostic was filed, that it names this reason
    and host, and that it actually contains observations. Anything past that is
    filed evidence for a human reviewer, not a machine-verified failure.
    """
    if path is None:
        raise SeriesError(
            f"reason {reason!r} requires --evidence pointing at a JSON diagnostic "
            "recorded independently of this command"
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SeriesError(f"{path} is not readable JSON evidence: {error}") from None
    if not isinstance(payload, dict):
        raise SeriesError(f"{path} must be a JSON object with {EVIDENCE_FIELDS}")
    missing = [field for field in EVIDENCE_FIELDS if not payload.get(field)]
    if missing:
        raise SeriesError(f"{path} is missing evidence fields {missing}")
    if payload["schema"] != EVIDENCE_SCHEMA:
        raise SeriesError(f"{path}: expected schema {EVIDENCE_SCHEMA}, got {payload['schema']!r}")
    if payload["reason"] != reason:
        raise SeriesError(
            f"{path} documents {payload['reason']!r} but recovery was asked for {reason!r}"
        )
    if payload["host_id"] != host_id():
        raise SeriesError(
            f"{path} was recorded on host {payload['host_id']!r}, not this host {host_id()!r}"
        )
    if not isinstance(payload["observations"], list) or not payload["observations"]:
        raise SeriesError(f"{path} records no observations")
    return {
        "path": str(path),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "payload": payload,
    }


def assert_reason_is_supported(
    records: Sequence[dict[str, Any]],
    attempt: dict[str, Any],
    reason: str,
    evidence: Path | None,
) -> dict[str, Any] | None:
    """The reason is a claim about the host and has to be checked, not believed.

    A round is only ever retried for an infrastructure failure, so a stated
    reason that the machine itself cannot corroborate is refused, and an attempt
    already recorded as failing for any other cause can never be relabelled.
    """
    if reason not in INFRASTRUCTURE_ABORT_REASONS:
        raise SeriesError(
            f"reason {reason!r} is not one of the frozen infrastructure reasons "
            f"{INFRASTRUCTURE_ABORT_REASONS}: rounds are never retried for any other cause"
        )
    aborts = events_for_attempt(records, attempt["attempt_id"], "attempt-aborted")
    disqualifying = [r for r in aborts if r.get("reason") not in INFRASTRUCTURE_ABORT_REASONS]
    if disqualifying:
        raise SeriesError(
            f"attempt {attempt['attempt_id']} is recorded as aborted for "
            f"{disqualifying[-1].get('reason')!r}, which is not an infrastructure failure; "
            "it cannot be relabelled and the series stops for review"
        )
    if reason == "vm-restart":
        if attempt.get("boot_id") == boot_id():
            raise SeriesError(
                f"attempt {attempt['attempt_id']} started on the current boot "
                f"{boot_id()}, so the host did not restart; --reason vm-restart is refused"
            )
        return None
    return load_infrastructure_evidence(evidence, reason)


def recover_round(
    artifacts: Path,
    run_id: str,
    *,
    reason: str,
    evidence: Path | None = None,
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
    arm = arm_for_run_id(run_id)
    records = verify_ledger(artifacts)
    if round_is_complete(artifacts, run_id, expected_ids=expected_ids):
        raise SeriesError(
            f"{run_id} is archived and valid; there is nothing to recover. "
            f"If its completion was never recorded, run `finalize --round {run_id}`"
        )

    attempt = open_attempt(records, run_id)
    if attempt is None:
        raise SeriesError(f"{run_id} has no unresolved attempt in {ledger_path(artifacts)}")
    attempt_id = attempt["attempt_id"]
    if attempt.get("boot_id") == boot_id() and alive(int(attempt.get("pid", -1))):
        raise SeriesError(
            f"attempt {attempt_id} is still running as pid {attempt.get('pid')}; "
            "refusing to quarantine a live round"
        )
    filed_evidence = assert_reason_is_supported(records, attempt, reason, evidence)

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
        "evidence": filed_evidence,
    }
    if state_path.is_file():
        # A quarantine interrupted mid-move resumes as itself: the reason and the
        # evidence it was filed under are part of that record, not of this call.
        persisted = json.loads(state_path.read_text(encoding="utf-8"))
        filed_digest = (filed_evidence or {}).get("sha256")
        persisted_digest = (persisted.get("evidence") or {}).get("sha256")
        if persisted.get("reason") != reason or persisted_digest != filed_digest:
            raise SeriesError(
                f"{state_path} was filed as {persisted.get('reason')!r} with evidence "
                f"{persisted_digest}; resuming it as {reason!r} with {filed_digest} "
                "would make the quarantine state and the ledger disagree"
            )
        state = {**state, **persisted}
        state["status"] = "in-progress"
    write_atomic(state_path, json.dumps(state, indent=2, sort_keys=True))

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
        write_atomic(state_path, json.dumps(state, indent=2, sort_keys=True))

    leftovers = conflicting_paths(artifacts, [run_id])
    if leftovers:
        raise SeriesError(
            f"{run_id} still has artifacts in the root after quarantine: {leftovers}"
        )

    if filed_evidence is not None:
        write_atomic(
            destination / QUARANTINE_EVIDENCE,
            json.dumps(filed_evidence, indent=2, sort_keys=True),
        )
    lines = [
        line
        for line in hash_tree(destination)
        if not line.endswith(f"  {QUARANTINE_HASHES}") and not line.endswith(f"  {QUARANTINE_STATE}")
    ]
    write_atomic(destination / QUARANTINE_HASHES, "".join(f"{line}\n" for line in lines))
    state["status"] = "complete"
    state["completed_at"] = datetime.now(UTC).isoformat()
    state["file_count"] = len(lines)
    write_atomic(state_path, json.dumps(state, indent=2, sort_keys=True))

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
            evidence_sha256=(filed_evidence or {}).get("sha256"),
            attempt_boot_id=attempt.get("boot_id"),
            attempt_host_id=attempt.get("host_id"),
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


ATTEMPT_BINDING_FIELDS = (
    "commit_sha",
    "runner_image_digest",
    "content_tree_sha256",
    "protocol_sha256",
)


def attempt_binding_problems(
    artifacts: Path,
    run_id: str,
    records: Sequence[dict[str, Any]],
    completed: dict[str, Any] | None,
) -> list[str]:
    """Check the whole relation start -> archived attempt/state -> completion.

    One archived round, one started event, one completion event, one attempt id,
    and the same arm, formal flag and frozen state in all of them: anything less
    would let two executions or two configurations hide behind one round id.
    """
    archived = round_paths(artifacts, run_id)["run_dir"] / "orchestration"
    problems: list[str] = []
    try:
        attempt = read_attempt_record(archived / ATTEMPT_FILE)
        round_state = json.loads((archived / "round-state.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, SeriesError) as error:
        return [f"{run_id}: cannot read archived attempt provenance: {error}"]

    arm = arm_for_run_id(run_id)
    attempt_id = attempt["attempt_id"]
    if attempt["run_id"] != run_id:
        problems.append(f"{ATTEMPT_FILE} belongs to {attempt['run_id']}, not {run_id}")
    if attempt.get("arm") != arm:
        problems.append(f"{ATTEMPT_FILE} records arm {attempt.get('arm')!r}, expected {arm!r}")
    if attempt.get("formal") is not True:
        problems.append(f"{ATTEMPT_FILE} is not marked formal")
    for field, value in (
        ("run_id", run_id),
        ("attempt_id", attempt_id),
        ("arm", arm),
        ("formal", True),
    ):
        if round_state.get(field) != value:
            problems.append(
                f"round-state.json {field} is {round_state.get(field)!r}, expected {value!r}"
            )
    if round_state.get("state") != attempt.get("state"):
        problems.append("round-state.json and attempt.json disagree about the frozen state")

    started = events_for_attempt(records, attempt_id, "attempt-started")
    if len(started) != 1:
        problems.append(f"{attempt_id} has {len(started)} attempt-started events, expected 1")
    else:
        state = attempt.get("state", {})
        if started[0].get("formal") is not True:
            problems.append("attempt-started does not claim the formal series")
        for field in ("run_id", "arm", *ATTEMPT_BINDING_FIELDS):
            expected = run_id if field == "run_id" else (arm if field == "arm" else state.get(field))
            if started[0].get(field) != expected:
                problems.append(
                    f"attempt-started {field} is {started[0].get(field)!r}, expected {expected!r}"
                )
    if completed is None:
        return problems

    for field, value in (("run_id", run_id), ("attempt_id", attempt_id), ("arm", arm)):
        if completed.get(field) != value:
            problems.append(
                f"attempt-completed {field} is {completed.get(field)!r}, expected {value!r}"
            )
    manifest = round_paths(artifacts, run_id)["run_dir"] / "hashes.sha256"
    try:
        digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    except OSError as error:
        return [*problems, f"{manifest} is unreadable: {error}"]
    if completed.get("hashes_sha256") != digest:
        problems.append(
            f"attempt-completed names manifest {completed.get('hashes_sha256')} "
            f"but {manifest} hashes to {digest}"
        )
    return problems


def finalize_round(
    artifacts: Path, run_id: str, *, expected_ids: Collection[str] | None = None
) -> dict[str, Any]:
    """Record the completion of a round archived just before the host stopped.

    Archiving, validating and recording completion cannot be one atomic step, so
    a host stop in between leaves a valid archive that the ledger does not yet
    call canonical. This closes exactly that gap: it re-validates the archive and
    all its hashes, requires the archived attempt to be the round's one open
    attempt, and then appends the single missing completion event. Running it
    again appends nothing.
    """
    arm = arm_for_run_id(run_id)
    records = verify_ledger(artifacts)
    validate_archived_round(artifacts, run_id, arm, expected_ids=expected_ids)
    paths = round_paths(artifacts, run_id)
    archived = paths["run_dir"] / "orchestration"
    attempt_id = read_attempt_record(archived / ATTEMPT_FILE)["attempt_id"]

    completed = [
        r for r in records if r.get("run_id") == run_id and r.get("event") == "attempt-completed"
    ]
    if completed:
        if len(completed) > 1 or completed[0].get("attempt_id") != attempt_id:
            raise SeriesError(
                f"{run_id} already has {len(completed)} completed attempts "
                f"and the archive holds {attempt_id}; this needs review, not finalization"
            )
        return completed[0]

    still_open = open_attempt(records, run_id)
    if still_open is None or still_open["attempt_id"] != attempt_id:
        raise SeriesError(
            f"{run_id} archives attempt {attempt_id}, which is not the round's open "
            "attempt; refusing to declare it canonical"
        )
    problems = attempt_binding_problems(artifacts, run_id, records, completed=None)
    if problems:
        raise SeriesError(f"{run_id} cannot be finalized:\n  " + "\n  ".join(problems))
    return append_ledger(
        artifacts,
        "attempt-completed",
        attempt_id=attempt_id,
        run_id=run_id,
        arm=arm,
        hashes_sha256=hashlib.sha256((paths["run_dir"] / "hashes.sha256").read_bytes()).hexdigest(),
        recorded_by="finalize",
        status="canonical: passed the archived-round validator",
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
            problems.append(
                f"{run_id} is archived but the ledger records no completed attempt; "
                f"if the host stopped between archiving and recording, run "
                f"`finalize --round {run_id}`"
            )
        if len(completed) > 1:
            problems.append(
                f"{run_id} has {len(completed)} completed attempts; "
                "exactly one execution may be canonical"
            )
        if not archived and completed:
            problems.append(
                f"{run_id} has a completed attempt in the ledger but is not archived and valid"
            )
        if archived and len(completed) == 1:
            problems.extend(attempt_binding_problems(artifacts, run_id, records, completed[0]))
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
    # The ledger entry comes first, so that the round's very first byte is the
    # one that makes the attempt recoverable. A host stop anywhere after this
    # point leaves an open attempt that `recover` can resolve; the reverse order
    # could leave artifacts that no ledger entry accounts for.
    attempt_id = new_attempt_id(run_id)
    if formal:
        append_ledger(
            artifacts,
            "attempt-started",
            attempt_id=attempt_id,
            run_id=run_id,
            arm=arm,
            formal=True,
            pid=os.getpid(),
            commit_sha=state["commit_sha"],
            runner_image_digest=state["runner_image_digest"],
            content_tree_sha256=state["content_tree_sha256"],
            protocol_sha256=state["protocol_sha256"],
            working_tree_dirty=state["working_tree_dirty"],
        )
    paths["staging"].mkdir(parents=True)
    write_attempt_record(paths["attempt"], attempt_id, run_id, arm, state, formal=formal)
    write_atomic(
        paths["state"],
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
    parser.add_argument(
        "command", choices=("plan", "run", "smoke", "recover", "finalize", "ledger")
    )
    parser.add_argument("--round", dest="round_id")
    parser.add_argument("--arm", choices=("legacy", "agent"))
    parser.add_argument("--reason", choices=INFRASTRUCTURE_ABORT_REASONS)
    parser.add_argument(
        "--evidence",
        type=Path,
        help="JSON diagnostic supporting an infrastructure reason other than vm-restart",
    )
    parser.add_argument("--samples", type=int, default=2)
    parser.add_argument("--dataset", type=Path, default=Path.home() / "datasets/malskillbench")
    parser.add_argument("--artifacts", type=Path, default=Path.home() / "s2-artifacts")
    args = parser.parse_args(argv)

    if args.command == "ledger":
        for record in repair_ledger_head(args.artifacts):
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
            evidence=args.evidence,
            expected_ids=split_sample_ids(args.dataset),
        )
        print(json.dumps(state, indent=2, sort_keys=True))
        return 0

    if args.command == "finalize":
        if not args.round_id:
            raise SeriesError("finalize requires --round")
        record = finalize_round(
            args.artifacts, args.round_id, expected_ids=split_sample_ids(args.dataset)
        )
        print(json.dumps(record, indent=2, sort_keys=True))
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
