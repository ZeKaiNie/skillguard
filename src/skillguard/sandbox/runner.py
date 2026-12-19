"""Consent-gated Docker execution. Untrusted scripts never run on the host."""
from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterable, Mapping, Sequence

CONSENT_VERSION = "skillguard-dynamic-consent-v1"
DEFAULT_IMAGE = "skillguard-runner:local"
SUPPORTED = {".py": "python3", ".sh": "sh", ".bash": "sh", ".js": "node"}
MAX_FILES = 2000
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_TRACE_BYTES = 2 * 1024 * 1024
MAX_EVENTS = 5000
TRACE_RE = re.compile(r"^\s*(?:(\d+)\s+)?(\d+\.\d+)\s+(\w+)\((.*)\)\s+=\s+(.+?)\s*$")
QUOTED_RE = re.compile(r'"(?:\\.|[^"\\])*"')
NETWORK_CALLS = {"connect", "bind", "sendto", "sendmsg", "sendmmsg"}
PROCESS_CALLS = {"execve", "execveat", "fork", "vfork", "clone", "clone3"}
FILE_CALLS = {"open", "openat", "openat2", "creat", "unlink", "unlinkat", "rename", "renameat", "renameat2", "mkdir", "mkdirat", "rmdir", "truncate", "chmod", "chown", "symlink"}
MUTATING_CALLS = FILE_CALLS - {"open", "openat", "openat2"}
SECRET_RE = re.compile(r"(?i)(password|token|api[_-]?key|secret)([=: ]+)[^\s,)}]+")


class SnapshotError(ValueError):
    """Invalid snapshot path, content, or hash."""


class ConsentError(PermissionError):
    """Explicit consent for this version of the policy is required."""


@dataclass(frozen=True)
class SandboxLimits:
    cpu_count: int = 1
    memory_bytes: int = 256 * 1024 * 1024
    pids: int = 32
    file_size_bytes: int = 8 * 1024 * 1024
    per_script_seconds: float = 15.0
    total_seconds: float = 60.0
    trace_bytes: int = MAX_TRACE_BYTES
    events: int = MAX_EVENTS

    def __post_init__(self) -> None:
        values = asdict(self)
        maxima = {"cpu_count": 1, "memory_bytes": 256 * 1024 * 1024, "pids": 32,
                  "file_size_bytes": 8 * 1024 * 1024, "per_script_seconds": 15.0,
                  "total_seconds": 60.0, "trace_bytes": MAX_TRACE_BYTES, "events": MAX_EVENTS}
        if any(not isinstance(v, (int, float)) or isinstance(v, bool) or v <= 0 or v > maxima[k] for k, v in values.items()):
            raise ValueError("sandbox limits must be positive and cannot weaken the default policy")

    def as_dict(self) -> dict[str, int | float]:
        return asdict(self)


@dataclass(frozen=True)
class TraceEvent:
    sequence: int
    at_ms: int
    kind: str
    path: str | None = None
    target: str | None = None
    command: str | None = None
    exit_code: int | None = None
    source_path: str | None = None
    source_line: int | None = None
    result: str | None = None
    observed_in_sandbox: bool = True
    evidence_truncated: bool = False

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class DynamicResult:
    requested: bool
    consented: bool
    executed: bool
    status: str
    collector_status: str
    events: tuple[TraceEvent, ...] = ()
    detail: str | None = None
    limits: Mapping[str, int | float] = field(default_factory=dict)
    snapshot_sha256: str | None = None
    image_id: str | None = None
    backend: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "events": [e.to_dict() for e in self.events], "limits": dict(self.limits)}


def _snapshot(files: Mapping[str, bytes | str] | Iterable[tuple[str, bytes | str]]) -> tuple[tuple[str, bytes], ...]:
    normalized: dict[str, bytes] = {}
    total = 0
    try:
        for path, content in (files.items() if isinstance(files, Mapping) else files):
            if not isinstance(path, str) or not path or "\x00" in path or "\\" in path:
                raise SnapshotError("snapshot paths must be canonical relative POSIX paths")
            if PurePosixPath(path).is_absolute() or re.match(r"^[A-Za-z]:", path) or any(p in ("", ".", "..") for p in path.split("/")):
                raise SnapshotError("snapshot path is absolute, non-canonical, or traverses outside the skill")
            if path in normalized:
                raise SnapshotError("duplicate snapshot path")
            if isinstance(content, str):
                content = content.encode("utf-8")
            if not isinstance(content, bytes):
                raise SnapshotError("snapshot content must be text or bytes")
            total += len(content)
            if len(content) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES or len(normalized) >= MAX_FILES:
                raise SnapshotError("snapshot exceeds import limits")
            normalized[path] = content
    except SnapshotError:
        raise
    except (TypeError, ValueError) as exc:
        raise SnapshotError("snapshot must contain path/content pairs") from exc
    if not normalized:
        raise SnapshotError("snapshot cannot be empty")
    paths = sorted(normalized)
    path_set = set(paths)
    for path in paths:
        if any(parent.as_posix() in path_set for parent in PurePosixPath(path).parents if parent.as_posix() != "."):
            raise SnapshotError("snapshot contains both a file and its parent path")
    return tuple((path, normalized[path]) for path in paths)


def _digest(items: Sequence[tuple[str, bytes]]) -> str:
    digest = hashlib.sha256()
    for path, content in items:
        digest.update(path.encode("utf-8"))
        digest.update(b"\0")
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


def snapshot_digest(files: Mapping[str, bytes | str] | Iterable[tuple[str, bytes | str]]) -> str:
    """SHA-256 of sorted UTF-8 path + NUL + u64-BE length + raw bytes entries."""
    return _digest(_snapshot(files))


def consent_is_valid(*, dynamic_enabled: bool, dynamic_consent: bool, consent_version: str | None) -> bool:
    return dynamic_enabled is True and dynamic_consent is True and consent_version == CONSENT_VERSION


def _run(args: Sequence[str], *, timeout: float, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    # Docker infrastructure commands only. Untrusted scripts never become host commands.
    return subprocess.run(list(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=max(.1, timeout), check=check, shell=False, close_fds=True)


def _safe_detail(exc: BaseException) -> str:
    # Raw Docker stderr can contain paths or environment values; never return it.
    if isinstance(exc, FileNotFoundError):
        return "Docker executable is unavailable"
    if isinstance(exc, subprocess.TimeoutExpired):
        return "Docker operation exceeded its time limit"
    return "Docker or trace collector is unavailable; no host fallback was used"


class _BwrapUnavailable(RuntimeError):
    """Bubblewrap cannot provide the required isolated mount namespace."""

    def __init__(self, detail: str = "Bubblewrap sandbox is unavailable") -> None:
        super().__init__(detail)
        self.detail = detail


def _bwrap_detail(exc: BaseException) -> str:
    if isinstance(exc, FileNotFoundError):
        return "Bubblewrap executable is unavailable"
    if isinstance(exc, subprocess.TimeoutExpired):
        return "Bubblewrap operation exceeded its time limit"
    if isinstance(exc, _BwrapUnavailable):
        return exc.detail
    return "Bubblewrap sandbox is unavailable"


def _which(binary: str) -> str | None:
    """Resolve an executable without ever treating a relative path as a command."""
    if os.path.isabs(binary):
        return binary if os.access(binary, os.X_OK) else None
    return shutil.which(binary)


def _bwrap_system_mounts(bwrap: str) -> list[str]:
    """Build the read-only host runtime view used by bubblewrap.

    Only fixed system directories are exposed. Host /etc is deliberately hidden
    because it may contain credentials. A private empty /etc and no /proc mount
    keep the sandbox functional on hosts that deny procfs remounts.
    """
    args = [bwrap, "--unshare-all", "--die-with-parent", "--new-session", "--clearenv"]
    for path in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32"):
        if os.path.exists(path):
            args.extend(["--ro-bind", path, path])
    args.extend(["--dir", "/etc", "--dev", "/dev"])
    return args


def _bwrap_preflight(bwrap: str, *, interpreters: Sequence[str], deadline: float) -> None:
    """Exercise the required namespaces and runtime before any Skill code runs."""
    strace = _which("strace")
    if strace is None:
        raise _BwrapUnavailable("strace executable is unavailable")
    args = _bwrap_system_mounts(bwrap)
    args += ["--size", "8388608", "--tmpfs", "/tmp", "--chdir", "/tmp",
             "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin", "--setenv", "HOME", "/tmp",
             "--", "/bin/sh", "-c"]
    checks = "command -v " + " && command -v ".join(map(shlex.quote, interpreters)) + " >/dev/null"
    probe = (f"{shlex.quote(strace)} -f -qq -e trace=none -o /tmp/skillguard-probe.trace -- "
             f"/bin/sh -c {shlex.quote(checks)}")
    args.append(probe)
    result = _run(args, timeout=_until(deadline, 5, "bubblewrap preflight"), check=False)
    if result.returncode != 0:
        # Do not expose stderr: it can contain host paths or environment values.
        raise _BwrapUnavailable("Bubblewrap namespace or runtime setup failed")


def _bwrap_script_args(bwrap: str, *, root: Path, trace_file: Path, strace: str, path: str, interpreter: str, limits: SandboxLimits) -> list[str]:
    """Construct one fully bounded bubblewrap invocation."""
    trace_file.touch(mode=0o600, exist_ok=True)
    args = _bwrap_system_mounts(bwrap)
    args += ["--ro-bind", str(root), "/skill",
             "--size", "8388608", "--tmpfs", "/tmp",
             "--size", str(limits.trace_bytes), "--tmpfs", "/trace",
             "--bind", str(trace_file), "/trace/skillguard.trace",
             "--chdir", "/skill",
             "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
             "--setenv", "HOME", "/tmp",
             "--", "/bin/sh", "-c"]
    # The shell is itself inside the isolated namespace. Every interpolated
    # value is either a fixed policy value or a canonical snapshot path.
    # RLIMIT_FSIZE bounds the host-backed trace file as well as script output.
    file_size_blocks = max(1, min(limits.file_size_bytes, limits.trace_bytes) // 512)
    command = (
        f"ulimit -t {max(1, math.ceil(limits.per_script_seconds))}; "
        f"ulimit -v {max(1, limits.memory_bytes // 1024)}; "
        f"ulimit -f {file_size_blocks}; "
        f"ulimit -u {limits.pids}; "
        f"exec {shlex.quote(strace)} -f -qq -ttt -s 512 -e trace=process,file,network "
        "-o /trace/skillguard.trace -- /usr/bin/env -i "
        "PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp "
        f"{shlex.quote(interpreter)} {shlex.quote('/skill/' + path)}"
    )
    args.append(command)
    return args


def _run_bwrap_script(args: Sequence[str], *, timeout: float) -> int:
    """Run one isolated script and return its interpreter exit status."""
    result = _run(args, timeout=timeout, check=False)
    return result.returncode


def _until(deadline: float, maximum: float, operation: str) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired(operation, timeout=maximum)
    return min(maximum, remaining)


def _resolve_image(docker: str, image: str, *, deadline: float) -> str:
    image_id = _run([docker, "image", "inspect", "--format", "{{.Id}}", image], timeout=_until(deadline, 5, "docker image inspect")).stdout.decode("ascii", "ignore").strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise RuntimeError("invalid local image identifier")
    return image_id


def _policy(docker: str, *, name: str, limits: SandboxLimits) -> list[str]:
    return [docker, "create", "--name", name, "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--pids-limit", str(limits.pids), "--memory", str(limits.memory_bytes),
            "--cpus", str(limits.cpu_count), "--ulimit", f"fsize={limits.file_size_bytes}:{limits.file_size_bytes}",
            "--user", "65534:65534", "--log-driver", "none", "--workdir", "/skill",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=8388608,mode=1777",
            "--tmpfs", f"/trace:rw,noexec,nosuid,nodev,size={limits.trace_bytes},mode=1777"]


def _preflight(docker: str, image_id: str, limits: SandboxLimits, *, deadline: float) -> None:
    name = "sg-probe-" + uuid.uuid4().hex
    create_attempted = False
    try:
        args = _policy(docker, name=name, limits=limits)
        args[args.index("--workdir") + 1] = "/tmp"
        # Exercise the tracer on a trusted empty utility, not merely its installation.
        probe = ["/usr/bin/strace", "-f", "-qq", "-e", "trace=none", "--", "/bin/sh", "-c",
                 "command -v python3 >/dev/null && command -v sh >/dev/null && command -v node >/dev/null"]
        create_attempted = True
        _run(args + ["--entrypoint", probe[0], image_id, *probe[1:]], timeout=_until(deadline, 5, "docker preflight create"))
        _run([docker, "start", name], timeout=_until(deadline, 5, "docker preflight start"))
        exit_code = _run([docker, "wait", name], timeout=_until(deadline, 5, "docker preflight wait")).stdout.strip()
        if exit_code != b"0":
            raise RuntimeError("required runner tools unavailable")
    finally:
        if create_attempted and not _remove_verified(docker, name):
            raise RuntimeError("probe cleanup failed")


def _remove_verified(docker: str, name: str) -> bool:
    """Remove even after an ambiguous create result, then verify no container remains."""
    try:
        _run([docker, "rm", "-f", name], timeout=5, check=False)
        remaining = _run([docker, "ps", "-a", "--filter", f"name=^/{name}$", "--format", "{{.ID}}"], timeout=5, check=False)
        return remaining.returncode == 0 and not remaining.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return False


def _stage(root: Path, items: Sequence[tuple[str, bytes]]) -> None:
    for relative, content in items:
        path = root.joinpath(*relative.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(0o444)
    for directory, _, _ in os.walk(root, topdown=False):
        Path(directory).chmod(0o555)


def _read_staged(root: Path, items: Sequence[tuple[str, bytes]]) -> str:
    return _digest(tuple((path, root.joinpath(*path.split("/")).read_bytes()) for path, _ in items))


def _strings(text: str) -> list[str]:
    result = []
    for match in QUOTED_RE.finditer(text):
        try:
            result.append(json.loads(match.group()))
        except json.JSONDecodeError:
            result.append(match.group()[1:-1])
    return result


def _redact(value: str | None) -> str | None:
    if value is None:
        return None
    return SECRET_RE.sub(r"\1\2[redacted]", value[:512])


def parse_trace(raw: bytes, *, source_path: str, start_sequence: int = 0, max_events: int = MAX_EVENTS,
                max_bytes: int = MAX_TRACE_BYTES, offset_ms: int = 0) -> tuple[list[TraceEvent], bool]:
    """Parse bounded observations. A network attempt never claims exfiltration succeeded."""
    # Treat a full bounded trace file as possibly clipped by the trace tmpfs.
    truncated = bool(raw) and len(raw) >= max_bytes
    if max_events <= 0:
        return [], bool(raw)
    events: list[TraceEvent] = []
    first_time: float | None = None
    for line in raw[:max_bytes].decode("utf-8", "replace").splitlines():
        match = TRACE_RE.match(line)
        if match is None:
            continue
        _, timestamp, syscall, args, returned = match.groups()
        now = float(timestamp)
        first_time = now if first_time is None else first_time
        quoted = _strings(args)
        path = None
        target = None
        command = None
        if syscall in NETWORK_CALLS:
            kind = "network_attempt"
            # Do not retain syscall arguments: sendto/sendmsg can contain payload data.
            target = syscall
            result = "blocked_or_failed" if returned.startswith("-1 ") else "syscall_completed"
        elif syscall == "socket":
            # AF_UNIX is local IPC, not a network attempt. Keep Internet-family socket creation visible.
            if "AF_INET" not in args and "AF_INET6" not in args:
                continue
            kind = "network_attempt"
            target = syscall
            result = "blocked_or_failed" if returned.startswith("-1 ") else "socket_created"
        elif syscall in PROCESS_CALLS:
            kind = "process"
            command = quoted[0][:512] if quoted else syscall
            result = returned[:512]
        elif syscall in FILE_CALLS:
            kind = "file_write" if syscall in MUTATING_CALLS or re.search(r"O_(?:WRONLY|RDWR|CREAT|TRUNC|APPEND)", args) else "file_read"
            path = quoted[0][:512] if quoted else None
            if path and path.startswith("/skill/"):
                path = path[7:]
            result = returned[:512]
        else:
            continue
        events.append(TraceEvent(sequence=start_sequence + len(events), at_ms=offset_ms + max(0, int((now - first_time) * 1000)),
                                 kind=kind, path=_redact(path), target=_redact(target), command=_redact(command), source_path=_redact(source_path),
                                 result=f"{syscall}: {result}", evidence_truncated=len(line) > 512))
        if len(events) >= max_events:
            truncated = True
            break
    return events, truncated


def run_dynamic(files: Mapping[str, bytes | str] | Iterable[tuple[str, bytes | str]], content_sha256: str, *,
                dynamic_enabled: bool, dynamic_consent: bool, consent_version: str | None,
                image: str = DEFAULT_IMAGE, docker_binary: str = "docker", bwrap_binary: str = "bwrap",
                limits: SandboxLimits = SandboxLimits()) -> DynamicResult:
    """Run supported scripts from a hash-verified snapshot in Docker or Linux bubblewrap."""
    if not dynamic_enabled:
        return DynamicResult(False, False, False, "not_requested", "not_requested", limits=limits.as_dict())
    if not consent_is_valid(dynamic_enabled=dynamic_enabled, dynamic_consent=dynamic_consent, consent_version=consent_version):
        raise ConsentError("explicit current-version confirmation is required for dynamic audit")
    if image != DEFAULT_IMAGE:
        raise ValueError(f"dynamic audit only accepts the configured local runner image {DEFAULT_IMAGE!r}")
    items = _snapshot(files)
    actual_hash = _digest(items)
    if actual_hash != content_sha256:
        raise SnapshotError("snapshot content hash does not match imported Skill")
    scripts = [(path, SUPPORTED[Path(path).suffix.lower()]) for path, _ in items if Path(path).suffix.lower() in SUPPORTED]
    if not scripts:
        return DynamicResult(True, True, False, "complete", "complete", detail="No Python, shell, or JavaScript scripts were present", limits=limits.as_dict(), snapshot_sha256=actual_hash)
    started = time.monotonic()
    deadline = started + limits.total_seconds
    backend = None
    docker_exec = _which(docker_binary)
    bwrap_exec = None
    strace_exec = None
    image_id = None
    docker_error: BaseException | None = None
    bwrap_error: BaseException | None = None
    if docker_exec is not None:
        try:
            image_id = _resolve_image(docker_exec, image, deadline=deadline)
            _preflight(docker_exec, image_id, limits, deadline=deadline)
            backend = "docker"
        except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
            docker_error = exc
            image_id = None
    if backend is None and platform.system() == "Linux":
        bwrap_exec = _which(bwrap_binary)
        strace_exec = _which("strace")
        if bwrap_exec is not None and strace_exec is not None:
            try:
                _bwrap_preflight(bwrap_exec, interpreters=sorted({interpreter for _, interpreter in scripts}), deadline=deadline)
                backend = "bwrap"
            except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                bwrap_error = exc
    if backend is None:
        if bwrap_error is not None:
            detail = _bwrap_detail(bwrap_error)
        elif docker_error is not None:
            detail = _safe_detail(docker_error)
        else:
            detail = "No supported dynamic sandbox backend is available"
        return DynamicResult(True, True, False, "unavailable", "unavailable", detail=detail, limits=limits.as_dict(), snapshot_sha256=actual_hash)

    events: list[TraceEvent] = []
    executed = False
    partial = False
    detail = None
    try:
        with tempfile.TemporaryDirectory(prefix="skillguard-snapshot-") as snapshot_dir, tempfile.TemporaryDirectory(prefix="skillguard-trace-") as trace_dir:
            root = Path(snapshot_dir)
            _stage(root, items)
            if _read_staged(root, items) != actual_hash:
                raise SnapshotError("staged snapshot integrity check failed")
            for path, interpreter in scripts:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or len(events) >= limits.events:
                    partial, detail = True, "Dynamic audit reached its time or event limit"
                    break
                script_started = time.monotonic()
                script_deadline = min(deadline, script_started + limits.per_script_seconds)
                def operation_timeout(maximum: float) -> float:
                    left = script_deadline - time.monotonic()
                    if left <= 0:
                        raise subprocess.TimeoutExpired(backend + " operation", timeout=maximum)
                    return min(maximum, left)
                trace_file = Path(trace_dir) / (uuid.uuid4().hex + ".trace")
                offset = max(0, int((time.monotonic() - started) * 1000))
                if backend == "bwrap":
                    try:
                        args = _bwrap_script_args(bwrap_exec, root=root, trace_file=trace_file, strace=strace_exec,
                                                  path=path, interpreter=interpreter, limits=limits)
                        try:
                            result = _run(args, timeout=operation_timeout(limits.per_script_seconds), check=False)
                            executed = True
                            exit_code = result.returncode
                        except subprocess.TimeoutExpired:
                            # Bubblewrap's die-with-parent option tears down the child tree.
                            executed = True
                            partial, detail = True, "A script exceeded its execution timeout"
                            exit_code = 124
                        if trace_file.is_file():
                            with trace_file.open("rb") as stream:
                                raw = stream.read(limits.trace_bytes + 1)
                            if raw:
                                parsed, truncated = parse_trace(raw, source_path="runtime://trace/" + path,
                                                                start_sequence=len(events),
                                                                max_events=max(0, limits.events - len(events) - 1),
                                                                max_bytes=limits.trace_bytes, offset_ms=offset)
                                events.extend(parsed)
                                if truncated:
                                    partial, detail = True, detail or "Trace output was truncated"
                            else:
                                partial, detail = True, detail or "Trace collector output was unavailable"
                        else:
                            partial, detail = True, detail or "Trace collector output was unavailable"
                        events.append(TraceEvent(len(events), max(offset, int((time.monotonic() - started) * 1000)),
                                                 "exit_status", exit_code=exit_code, source_path=path,
                                                 result="completed" if exit_code == 0 else "nonzero_exit"))
                    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as exc:
                        partial, detail = True, detail or _bwrap_detail(exc)
                    finally:
                        if trace_file.exists():
                            trace_file.unlink()
                    continue
                name = "sg-audit-" + uuid.uuid4().hex
                create_attempted = False
                try:
                    args = _policy(docker_exec, name=name, limits=limits)
                    args += ["--mount", f"type=bind,src={root},dst=/skill,readonly", "--entrypoint", "/usr/bin/strace", image_id,
                             "-f", "-qq", "-ttt", "-s", "512", "-e", "trace=process,file,network", "-o", "/trace/skillguard.trace",
                             "--", "/usr/bin/env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/tmp", interpreter, "/skill/" + path]
                    create_attempted = True
                    _run(args, timeout=operation_timeout(5))
                    # Once start is sent, Docker may start even if the client times out;
                    # report the attempt conservatively as executed and retain partial status.
                    executed = True
                    _run([docker_exec, "start", name], timeout=operation_timeout(5))
                    try:
                        exit_code = int(_run([docker_exec, "wait", name], timeout=operation_timeout(limits.per_script_seconds)).stdout.strip())
                    except subprocess.TimeoutExpired:
                        partial, detail = True, "A script exceeded its execution timeout"
                        _run([docker_exec, "kill", name], timeout=2, check=False)
                        _run([docker_exec, "wait", name], timeout=3, check=False)
                        exit_code = 124
                    # Trace collection has a small teardown grace after the script deadline.
                    copied = _run([docker_exec, "cp", name + ":/trace/skillguard.trace", str(trace_file)], timeout=_until(deadline, 3, "docker trace copy"), check=False)
                    if copied.returncode != 0 or not trace_file.is_file():
                        partial, detail = True, detail or "Trace collector output was unavailable"
                    else:
                        with trace_file.open("rb") as stream:
                            raw = stream.read(limits.trace_bytes + 1)
                        # runtime:// marks collector evidence and avoids claiming a source line caused it.
                        parsed, truncated = parse_trace(raw, source_path="runtime://trace/" + path, start_sequence=len(events), max_events=max(0, limits.events - len(events) - 1), max_bytes=limits.trace_bytes, offset_ms=offset)
                        events.extend(parsed)
                        if truncated:
                            partial, detail = True, detail or "Trace output was truncated"
                    events.append(TraceEvent(len(events), max(offset, int((time.monotonic() - started) * 1000)), "exit_status", exit_code=exit_code, source_path=path, result="completed" if exit_code == 0 else "nonzero_exit"))
                except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as exc:
                    partial, detail = True, detail or _safe_detail(exc)
                finally:
                    if create_attempted:
                        if not _remove_verified(docker_exec, name):
                            partial, detail = True, "Docker container cleanup could not be verified"
                    if trace_file.exists():
                        trace_file.unlink()
            if _read_staged(root, items) != actual_hash:
                partial, detail = True, "Snapshot changed during dynamic audit"
            for directory, _, _ in os.walk(root):
                Path(directory).chmod(0o755)
            for path, _ in items:
                root.joinpath(*path.split("/")).chmod(0o644)
    except (OSError, SnapshotError):
        partial, detail = True, "Snapshot integrity or temporary cleanup failed"
    return DynamicResult(True, True, executed, "partial" if partial else "complete",
                         "partial" if partial else "complete", tuple(events[:limits.events]),
                         detail, limits.as_dict(), actual_hash, image_id, backend)
