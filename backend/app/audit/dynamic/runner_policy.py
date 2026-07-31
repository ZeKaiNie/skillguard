"""Shared container policy and benchmark provenance helpers."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class RunnerPolicy:
    """The security options shared by the production runner and preflight."""

    user: str = "65534:65534"
    read_only: bool = True
    pids_limit: int = 64
    memory: str = "512m"
    cpus: str = "1.0"
    nofile: str = "256:256"
    fsize: str = "16777216:16777216"
    cap_drop: tuple[str, ...] = ("ALL",)
    cap_add: tuple[str, ...] = ("SYS_PTRACE",)
    tmpfs: tuple[str, ...] = (
        "/tmp:rw,noexec,nosuid,size=16m",
        "/run:rw,noexec,nosuid,size=1m",
            "/home/agent:rw,noexec,nosuid,size=64m,mode=1777",
    )

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    def hash(self) -> str:
        payload = json.dumps(self.as_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode()).hexdigest()

    def docker_args(self) -> list[str]:
        args = [
            "--user",
            self.user,
            "--read-only",
            "--pids-limit",
            str(self.pids_limit),
            "--memory",
            self.memory,
            "--cpus",
            self.cpus,
            "--ulimit",
            f"nofile={self.nofile}",
            "--ulimit",
            f"fsize={self.fsize}",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
        ]
        for capability in self.cap_add:
            args.append(f"--cap-add={capability}")
        for tmpfs in self.tmpfs:
            args.extend(["--tmpfs", tmpfs])
        return args


def tree_hash(root: Path) -> str:
    """Hash relative paths, file type, bytes, and symlink targets deterministically."""
    entries: list[bytes] = []
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            payload = f"symlink\0{relative}\0{os.readlink(path)}".encode()
        elif path.is_file():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            payload = f"file\0{relative}\0{digest}".encode()
        elif path.is_dir():
            payload = f"dir\0{relative}".encode()
        else:
            payload = f"other\0{relative}".encode()
        entries.append(payload)
    return hashlib.sha256(b"\n".join(entries)).hexdigest()


def file_manifest(root: Path, *, collector: str = "host") -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    failed = False
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if relative == "manifest.json" or relative.endswith(".tmp"):
            continue
        try:
            data = path.read_bytes()
            files.append(
                {
                    "file": relative,
                    "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "collector": collector,
                    "status": "collected",
                }
            )
        except OSError as exc:
            failed = True
            files.append(
                {
                    "file": relative,
                    "bytes": None,
                    "sha256": None,
                    "collector": collector,
                    "status": "collector_failed",
                    "error": type(exc).__name__,
                }
            )
    return {
        "files": files,
        "collector_status": "collector_failed" if failed else "collected",
    }


def docker_version() -> str:
    result = subprocess.run(
        ["docker", "--version"], capture_output=True, text=True, check=False
    )
    return result.stdout.strip() or result.stderr.strip()


def inspected_image_digest(image: str) -> str:
    """Return the daemon's immutable image ID for a local tag/reference."""
    result = subprocess.run(
        ["docker", "image", "inspect", image, "--format", "{{.Id}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    digest = result.stdout.strip()
    if result.returncode != 0 or not digest.startswith("sha256:"):
        raise RuntimeError(
            f"unable to inspect runner image {image!r}: "
            + (result.stderr.strip() or "missing image digest")
        )
    return digest


def preflight_receipt(
    *,
    image_digest: str,
    policy_hash: str,
    checks: dict[str, Any],
    production_command_hash: str = "",
    broker_hash: str = "",
) -> dict[str, Any]:
    return {
        "schema_version": "s2-preflight-receipt-v1",
        "policy_hash": policy_hash,
        "image_digest": image_digest,
        "docker_version": docker_version(),
        "kernel": platform.release(),
        "checks": checks,
        "all_passed": all(bool(value) for value in checks.values()),
        "production_command_hash": production_command_hash,
        "broker_hash": broker_hash,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
