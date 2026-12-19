from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from skillguard.sandbox import (
    CONSENT_VERSION,
    ConsentError,
    SandboxLimits,
    SnapshotError,
    parse_trace,
    run_dynamic,
    snapshot_digest,
)


def authorized(files: dict[str, str | bytes], **kwargs):
    return run_dynamic(
        files,
        snapshot_digest(files),
        dynamic_enabled=True,
        dynamic_consent=True,
        consent_version=CONSENT_VERSION,
        **kwargs,
    )


def test_snapshot_hash_is_order_independent_and_uses_utf8_and_explicit_lengths():
    first = {"b.js": "π", "SKILL.md": "x"}
    second = {"SKILL.md": "x", "b.js": "π"}
    expected = hashlib.sha256()
    for path, text in sorted(first.items()):
        content = text.encode()
        expected.update(path.encode())
        expected.update(b"\0")
        expected.update(len(content).to_bytes(8, "big"))
        expected.update(content)
    assert snapshot_digest(first) == snapshot_digest(second) == expected.hexdigest()


@pytest.mark.parametrize("path", ["../escape.py", "/absolute.py", "C:/drive.py", "a\\b.py", "a//b.py", "./x.py"])
def test_snapshot_paths_cannot_escape_or_be_noncanonical(path: str):
    with pytest.raises(SnapshotError):
        snapshot_digest({path: "pass"})


def test_snapshot_rejects_file_parent_collisions_and_empty_input():
    with pytest.raises(SnapshotError, match="parent path"):
        snapshot_digest({"pkg": "file", "pkg/a.py": "pass"})
    with pytest.raises(SnapshotError, match="empty"):
        snapshot_digest({})


def test_dynamic_is_skipped_without_examining_or_executing_any_snapshot():
    with patch("skillguard.sandbox.runner.subprocess.run") as call:
        result = run_dynamic({}, "", dynamic_enabled=False, dynamic_consent=False, consent_version=None)
    assert result.status == "not_requested"
    assert result.executed is False
    call.assert_not_called()


@pytest.mark.parametrize(
    ("enabled", "consented", "version"),
    [(True, False, CONSENT_VERSION), (True, True, "old-version")],
)
def test_stale_or_missing_consent_is_rejected_before_docker(enabled, consented, version):
    with patch("skillguard.sandbox.runner.subprocess.run") as call:
        with pytest.raises(ConsentError):
            run_dynamic({"run.py": "pass"}, snapshot_digest({"run.py": "pass"}),
                        dynamic_enabled=enabled, dynamic_consent=consented, consent_version=version)
    call.assert_not_called()


def test_snapshot_hash_must_match_before_docker():
    with patch("skillguard.sandbox.runner.subprocess.run") as call:
        with pytest.raises(SnapshotError, match="hash"):
            run_dynamic({"run.py": "pass"}, "0" * 64, dynamic_enabled=True,
                        dynamic_consent=True, consent_version=CONSENT_VERSION)
    call.assert_not_called()


def test_no_scripts_is_a_real_complete_skip_without_docker():
    files = {"SKILL.md": "---\nname: demo\n---\nhello"}
    with patch("skillguard.sandbox.runner.subprocess.run") as call:
        result = authorized(files)
    assert (result.requested, result.consented, result.executed, result.status) == (True, True, False, "complete")
    call.assert_not_called()


def test_unsupported_script_extensions_are_reported_complete_without_docker():
    files = {"SKILL.md": "---\nname: demo\n---\nhello", "run.rb": "puts 'must not run'"}
    with patch("skillguard.sandbox.runner.subprocess.run") as call:
        result = authorized(files)
    assert result.status == result.collector_status == "complete"
    assert result.executed is False
    assert "No Python, shell, or JavaScript scripts" in (result.detail or "")
    call.assert_not_called()


def test_missing_docker_is_unavailable_and_never_runs_host_interpreter():
    files = {"run.py": "raise RuntimeError('must not run here')"}
    with patch("skillguard.sandbox.runner.shutil.which", return_value=None), patch("skillguard.sandbox.runner.subprocess.run") as call:
        result = authorized(files)
    assert result.status == result.collector_status == "unavailable"
    assert result.executed is False
    assert result.backend is None
    call.assert_not_called()


def test_trace_reports_runtime_observations_without_payload_or_false_exfil_claim():
    raw = (
        b'1700000000.000000 socket(AF_UNIX, SOCK_STREAM, 0) = 3\n'
        b'1700000000.010000 socket(AF_INET, SOCK_STREAM, 0) = 3\n'
        b'1700000000.020000 connect(3, {sa_family=AF_INET, sin_port=htons(80), secret="TOKEN-NEVER-STORE"}, 16) = -1 ENETUNREACH (Network is unreachable)\n'
        b'1700000000.030000 openat(AT_FDCWD, "/skill/data.txt", O_RDONLY) = 4\n'
        b'1700000000.040000 openat(AT_FDCWD, "/skill/out.txt", O_WRONLY|O_CREAT, 0600) = 5\n'
        b'1700000000.050000 execve("/usr/bin/node", ["node", "secret-arg"], 0) = 0\n'
    )
    events, truncated = parse_trace(raw, source_path="runtime://trace/run.js")
    assert truncated is False
    assert [event.kind for event in events] == ["network_attempt", "network_attempt", "file_read", "file_write", "process"]
    assert events[0].result.startswith("socket:")
    connect = events[1]
    assert connect.result.startswith("connect: blocked_or_failed")
    assert "TOKEN-NEVER-STORE" not in repr([event.to_dict() for event in events])
    assert "secret-arg" not in repr([event.to_dict() for event in events])
    assert events[2].path == "data.txt" and events[3].path == "out.txt"
    assert events[-1].command == "/usr/bin/node"
    assert events[-1].source_path == "runtime://trace/run.js"
    assert all(event.source_line is None for event in events)


def test_trace_size_and_event_limits_are_honestly_reported():
    raw = b"1700000000.0 open(\"/skill/a\", O_RDONLY) = 3\n" * 5
    events, truncated = parse_trace(raw, source_path="runtime://trace/a.py", max_events=2)
    assert len(events) == 2
    assert truncated is True


def test_trace_redacts_secret_like_path_fields():
    raw = b'1700000000.0 openat(AT_FDCWD, "/skill/password=supersecret.txt", O_RDONLY) = 3\n'
    events, _ = parse_trace(raw, source_path="runtime://trace/run.py")
    assert len(events) == 1
    assert "supersecret" not in repr(events[0].to_dict())
    assert "[redacted]" in (events[0].path or "")
    events, truncated = parse_trace(raw, source_path="runtime://trace/a.py", max_bytes=10)
    assert events == []
    assert truncated is True


def _mock_docker_success(monkeypatch: pytest.MonkeyPatch, trace: bytes):
    image_id = "sha256:" + "a" * 64
    calls: list[list[str]] = []

    def fake_run(args, **kwargs):
        args = list(args)
        calls.append(args)
        if args[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(args, 0, stdout=(image_id + "\n").encode(), stderr=b"")
        if args[1] == "cp":
            Path(args[-1]).write_bytes(trace)
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")
        if args[1] == "wait":
            return subprocess.CompletedProcess(args, 0, stdout=b"0\n", stderr=b"")
        if args[1] == "ps":
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")
        if args[1] == "rm":
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")
        if args[1] == "create":
            return subprocess.CompletedProcess(args, 0, stdout=b"containerid\n", stderr=b"")
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr("skillguard.sandbox.runner.shutil.which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr("skillguard.sandbox.runner.subprocess.run", fake_run)
    return calls


def test_successful_run_uses_docker_policy_and_returns_observed_trace(monkeypatch):
    calls = _mock_docker_success(
        monkeypatch,
        b'1700000000.0 execve("/usr/bin/python3", ["python3", "/skill/run.py"], 0) = 0\n'
        b'1700000000.1 openat(AT_FDCWD, "/skill/run.py", O_RDONLY) = 3\n',
    )
    result = authorized({"run.py": "print('fixture')"})
    assert result.status == "complete" and result.executed
    assert result.backend == "docker"
    assert result.snapshot_sha256 == snapshot_digest({"run.py": "print('fixture')"})
    assert result.image_id == "sha256:" + "a" * 64
    assert any(event.kind == "exit_status" and event.exit_code == 0 for event in result.events)
    create = next(args for args in calls if args[1] == "create" and any(value.startswith("sg-audit-") for value in args))
    assert "--network" in create and create[create.index("--network") + 1] == "none"
    assert "--read-only" in create and "--cap-drop" in create and "ALL" in create
    assert "--security-opt" in create and "no-new-privileges" in create
    assert "--memory" in create and str(256 * 1024 * 1024) in create
    assert "--cpus" in create and "1" in create
    assert "--pids-limit" in create and "32" in create
    assert "readonly" in " ".join(create)
    assert any(args[1] == "rm" for args in calls)
    assert any(args[1] == "ps" for args in calls)


def test_ambiguous_create_timeout_still_attempts_remove_and_verifies_absence(monkeypatch):
    image_id = "sha256:" + "b" * 64
    calls = []

    def fake_run(args, **kwargs):
        args = list(args)
        calls.append(args)
        if args[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(args, 0, stdout=(image_id + "\n").encode(), stderr=b"")
        if args[1] == "create" and any(arg.startswith("sg-audit-") for arg in args):
            raise subprocess.TimeoutExpired(args, kwargs.get("timeout", 1))
        if args[1] == "ps":
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")
        if args[1] == "wait":
            return subprocess.CompletedProcess(args, 0, stdout=b"0\n", stderr=b"")
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr("skillguard.sandbox.runner.shutil.which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr("skillguard.sandbox.runner.subprocess.run", fake_run)
    result = authorized({"run.py": "pass"})
    assert result.status == "partial" and not result.executed
    attempted = next(args for args in calls if args[1] == "create" and any(arg.startswith("sg-audit-") for arg in args))
    name = attempted[attempted.index("--name") + 1]
    assert any(args[1:3] == ["rm", "-f"] and args[-1] == name for args in calls)
    assert any(args[1] == "ps" and f"name=^/{name}$" in args for args in calls)


def test_snapshot_is_rehashed_after_container_run(monkeypatch):
    image_id = "sha256:" + "c" * 64
    calls = []
    mount_root: Path | None = None

    def fake_run(args, **kwargs):
        nonlocal mount_root
        args = list(args)
        calls.append(args)
        if args[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(args, 0, stdout=(image_id + "\n").encode(), stderr=b"")
        if args[1] == "create" and any(value.startswith("sg-audit-") for value in args):
            mount = next(value for value in args if value.startswith("type=bind,src="))
            mount_root = Path(mount.split("src=", 1)[1].split(",dst=", 1)[0])
        if args[1] == "start" and mount_root is not None:
            staged = mount_root / "run.py"
            staged.chmod(0o644)
            staged.write_text("changed", encoding="utf-8")
        if args[1] == "wait":
            return subprocess.CompletedProcess(args, 0, stdout=b"0\n", stderr=b"")
        if args[1] == "cp":
            Path(args[-1]).write_bytes(b"")
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")
        if args[1] == "ps":
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr("skillguard.sandbox.runner.shutil.which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr("skillguard.sandbox.runner.subprocess.run", fake_run)
    result = authorized({"run.py": "pass"})
    assert result.status == "partial"
    assert result.detail == "Snapshot changed during dynamic audit"


def test_unavailable_or_broken_image_fails_closed_before_script_start(monkeypatch):
    calls = []

    def fake_run(args, **kwargs):
        calls.append(list(args))
        raise subprocess.CalledProcessError(1, args, stderr=b"private detail")

    monkeypatch.setattr("skillguard.sandbox.runner.shutil.which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr("skillguard.sandbox.runner.subprocess.run", fake_run)
    result = authorized({"run.py": "pass"})
    assert result.status == "unavailable" and result.executed is False
    assert "private detail" not in (result.detail or "")
    assert not any(args[1] == "start" for args in calls)


def test_script_timeout_is_partial_and_container_is_removed(monkeypatch):
    image_id = "sha256:" + "d" * 64
    calls = []
    wait_count = 0

    def fake_run(args, **kwargs):
        nonlocal wait_count
        args = list(args)
        calls.append(args)
        if args[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(args, 0, stdout=(image_id + "\n").encode(), stderr=b"")
        if args[1] == "wait":
            wait_count += 1
            if wait_count == 2:
                raise subprocess.TimeoutExpired(args, kwargs.get("timeout", 1))
            return subprocess.CompletedProcess(args, 0, stdout=(b"0\n" if wait_count == 1 else b"124\n"), stderr=b"")
        if args[1] == "cp":
            Path(args[-1]).write_bytes(b"")
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")
        if args[1] == "ps":
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr("skillguard.sandbox.runner.shutil.which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr("skillguard.sandbox.runner.subprocess.run", fake_run)
    result = authorized({"run.py": "pass"})
    assert result.status == "partial" and result.executed
    assert result.detail == "A script exceeded its execution timeout"
    assert any(args[1] == "kill" for args in calls)
    assert any(args[1:3] == ["rm", "-f"] for args in calls)


def test_custom_unpinned_image_is_rejected_before_docker():
    files = {"run.py": "pass"}
    with patch("skillguard.sandbox.runner.subprocess.run") as call:
        with pytest.raises(ValueError, match="configured local runner image"):
            run_dynamic(files, snapshot_digest(files), dynamic_enabled=True, dynamic_consent=True,
                        consent_version=CONSENT_VERSION, image="untrusted:latest")
    call.assert_not_called()


def test_limits_cannot_be_raised_above_declared_policy():
    with pytest.raises(ValueError):
        SandboxLimits(memory_bytes=512 * 1024 * 1024)
    with pytest.raises(ValueError):
        SandboxLimits(total_seconds=120)


def _mock_bwrap_success(monkeypatch: pytest.MonkeyPatch, trace: bytes, *, docker_available: bool = False):
    calls: list[list[str]] = []

    def fake_run(args, **kwargs):
        args = list(args)
        calls.append(args)
        # Script calls bind one pre-created host trace file into the private /trace tmpfs.
        if "--bind" in args:
            bind_at = args.index("--bind")
            Path(args[bind_at + 1]).write_bytes(trace)
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    def fake_which(binary: str):
        return {
            "docker": "/usr/bin/docker" if docker_available else None,
            "bwrap": "/usr/bin/bwrap",
            "strace": "/usr/bin/strace",
        }.get(binary)

    monkeypatch.setattr("skillguard.sandbox.runner.shutil.which", fake_which)
    monkeypatch.setattr("skillguard.sandbox.runner.platform.system", lambda: "Linux")
    monkeypatch.setattr("skillguard.sandbox.runner.subprocess.run", fake_run)
    return calls


def test_bwrap_fallback_uses_isolated_readonly_mounts_clean_environment_and_strace(monkeypatch):
    trace = (
        b'1700000000.0 execve("/usr/bin/python3", ["python3", "/skill/run.py"], 0) = 0\n'
        b'1700000000.1 openat(AT_FDCWD, "/skill/run.py", O_RDONLY) = 3\n'
        b'1700000000.2 openat(AT_FDCWD, "/skill/out.txt", O_WRONLY|O_CREAT, 0600) = -1 EROFS (Read-only file system)\n'
    )
    calls = _mock_bwrap_success(monkeypatch, trace)

    result = authorized({"run.py": "open('out.txt', 'w')"})

    assert result.backend == "bwrap" and result.image_id is None
    assert result.status == result.collector_status == "complete"
    assert result.executed is True
    assert any(event.kind == "process" for event in result.events)
    assert any(event.kind == "file_write" and event.result.endswith("EROFS (Read-only file system)") for event in result.events)
    invocation = next(args for args in calls if "--bind" in args)
    assert "--unshare-all" in invocation
    assert "--clearenv" in invocation
    assert "--ro-bind" in invocation and "/skill" in invocation
    assert "--tmpfs" in invocation and "/tmp" in invocation and "/trace" in invocation
    assert "--proc" not in invocation  # procfs is not required on restricted hosts.
    assert "strace" in " ".join(invocation) and "env -i" in " ".join(invocation)
    assert any(event.kind == "file_read" and event.path == "run.py" for event in result.events)


def test_docker_preflight_failure_falls_back_to_bwrap(monkeypatch):
    calls = _mock_bwrap_success(monkeypatch, b'1700000000.0 execve("/usr/bin/python3", [], 0) = 0\n', docker_available=True)

    def docker_broken(args, **kwargs):
        args = list(args)
        if args[1:3] == ["image", "inspect"]:
            raise subprocess.CalledProcessError(1, args, stderr=b"private image detail")
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr("skillguard.sandbox.runner.subprocess.run", docker_broken)
    result = authorized({"run.py": "pass"})
    assert result.backend == "bwrap" and result.executed
    assert "private image detail" not in (result.detail or "")
    assert any("--unshare-all" in args for args in calls)


def test_bwrap_preflight_failure_fails_closed_without_running_snapshot(monkeypatch):
    calls = []

    def fake_which(binary: str):
        return {"docker": None, "bwrap": "/usr/bin/bwrap", "strace": "/usr/bin/strace"}.get(binary)

    def fake_run(args, **kwargs):
        calls.append(list(args))
        return subprocess.CompletedProcess(args, 1, stdout=b"", stderr=b"proc mount denied: /secret/path")

    monkeypatch.setattr("skillguard.sandbox.runner.shutil.which", fake_which)
    monkeypatch.setattr("skillguard.sandbox.runner.platform.system", lambda: "Linux")
    monkeypatch.setattr("skillguard.sandbox.runner.subprocess.run", fake_run)
    result = authorized({"run.py": "pass"})
    assert result.status == "unavailable" and not result.executed and result.backend is None
    assert result.detail == "Bubblewrap namespace or runtime setup failed"
    assert "/secret/path" not in (result.detail or "")
    assert len(calls) == 1 and "--unshare-all" in calls[0]


def test_bwrap_timeout_is_partial_and_reports_runtime_attempt(monkeypatch):
    calls = []

    def fake_which(binary: str):
        return {"docker": None, "bwrap": "/usr/bin/bwrap", "strace": "/usr/bin/strace"}.get(binary)

    def fake_run(args, **kwargs):
        calls.append(list(args))
        if "--bind" in args:
            raise subprocess.TimeoutExpired(args, kwargs["timeout"])
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr("skillguard.sandbox.runner.shutil.which", fake_which)
    monkeypatch.setattr("skillguard.sandbox.runner.platform.system", lambda: "Linux")
    monkeypatch.setattr("skillguard.sandbox.runner.subprocess.run", fake_run)
    result = authorized({"run.py": "while True: pass"})
    assert result.status == result.collector_status == "partial"
    assert result.backend == "bwrap" and result.executed is True
    assert result.detail == "A script exceeded its execution timeout"
