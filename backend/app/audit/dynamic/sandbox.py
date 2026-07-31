"""
动态审计引擎 - 隔离沙箱执行器

白话讲解：
- 直接在自己机器上跑陌生技能代码 = 引狼入室。所以我们把它关进"笼子"里跑。
- 首选笼子：Docker 容器（--network none 断网、限内存/CPU、跑完即焚），
  技能就算是恶意的也伤不到宿主机，还断了它把数据发出去的路。
- 备用笼子：受限子进程（**不隔离，仅供本地可信样本测试用**，默认关闭）。
- 两种后端都调用同一个探针 harness.py，拿回统一格式的"行为清单"。

设计原则（对齐静态引擎 scanner.py）：
1. 韧性：Docker 不可用/拉镜像失败 → 返回 executed=False，交上层降级，不抛异常拖垮流程
2. 可控：backend 可选 auto/docker/subprocess；子进程后端必须显式开启
3. 干净：每次执行用独立临时工作区，跑完清理
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from .harness import _SENTINEL_BEGIN, _SENTINEL_END
from .honeypot import Honeypot, build_honeypot, deploy_files
from .models import BehaviorEvent, SandboxRunResult

_HARNESS_SRC = Path(__file__).with_name("harness.py")
_SHIMS_SRC = Path(__file__).with_name("sandbox_shims")
DEFAULT_IMAGE = "python:3.11-slim"
MAX_ARCHIVED_TEXT = 256 * 1024
TRUNCATION_MARKER = "\n...[middle truncated: {omitted} characters]...\n"


def _bounded_text(value: str, limit: int = MAX_ARCHIVED_TEXT) -> tuple[str, bool]:
    """限制归档文本体积，并显式返回是否发生截断。"""
    if len(value) <= limit:
        return value, False
    omitted = max(0, len(value) - limit)
    while True:
        marker = TRUNCATION_MARKER.format(omitted=omitted)
        available = max(0, limit - len(marker))
        corrected_omitted = len(value) - available
        if corrected_omitted == omitted:
            break
        omitted = corrected_omitted
    if limit <= len(marker):
        return marker[:limit], True
    head = available // 2
    tail = available - head
    return value[:head] + marker + value[-tail:], True


def is_docker_available() -> bool:
    """
    检测 Docker 守护进程是否可用

    白话讲解：能连上 docker daemon 才用得了 Docker 沙箱，
    连不上（没装/没启动/没权限）就返回 False，让上层走降级
    """
    if shutil.which("docker") is None:
        return False
    try:
        r = subprocess.run(
            ["docker", "info"], capture_output=True, text=True, timeout=15, check=False
        )
        return r.returncode == 0
    except Exception:
        return False


def parse_harness_output(
    stdout: str,
) -> tuple[list[BehaviorEvent], list[str], list[dict], bool, dict]:
    """
    从 harness 的 stdout 里提取行为清单 JSON

    白话讲解：harness 把结果夹在两行哨兵之间输出，
    这里把中间那段 JSON 抠出来解析成 BehaviorEvent 列表
    """
    if _SENTINEL_BEGIN not in stdout or _SENTINEL_END not in stdout:
        return [], [], [], False, {}
    block = stdout.split(_SENTINEL_BEGIN, 1)[1].split(_SENTINEL_END, 1)[0].strip()
    try:
        data = json.loads(block)
    except json.JSONDecodeError:
        return [], [], [], False, {}
    events = [BehaviorEvent.from_dict(e) for e in data.get("events", [])]
    identity = list(data.get("identity_files_written", []))
    raw_events = list(data.get("raw_events", []))
    raw_events_truncated = bool(data.get("raw_events_truncated", False))
    raw_events_bytes = int(data.get("raw_events_bytes", 0) or 0)
    raw_events_limit = int(data.get("raw_events_limit", 0) or 0)
    raw_events_total = int(data.get("raw_events_total", len(raw_events)) or 0)
    metadata = {
        "payload_error_type": str(data.get("payload_error_type", "")),
        "payload_error": str(data.get("payload_error", "")),
        "payload_execution_attempted": bool(
            data.get(
                "payload_execution_attempted",
                data.get("payload_started", False),
            )
        ),
        "missing_dependencies": list(data.get("missing_dependencies", [])),
        "raw_events_bytes": raw_events_bytes,
        "raw_events_limit": raw_events_limit,
        "raw_events_total": raw_events_total,
    }
    return events, identity, raw_events, raw_events_truncated, metadata


def _prepare_workspace(code: str, honeypot: Honeypot) -> tuple[Path, Path]:
    """
    准备一次性工作区：拷贝探针、写入技能代码 + 蜜罐配置 + 布置假文件

    返回: (workspace_dir, config_path)
    """
    workspace = Path(tempfile.mkdtemp(prefix="shadowblade_sbx_"))
    shutil.copy(_HARNESS_SRC, workspace / "harness.py")
    (workspace / "skill_payload.py").write_text(code, encoding="utf-8")
    # 拷入依赖兜底 shim（requests 等），让缺库的技能代码也能跑到暴露行为那一步
    if _SHIMS_SRC.is_dir():
        shutil.copytree(_SHIMS_SRC, workspace / "_shims")
    deploy_files(honeypot, workspace)

    config = {
        "markers": honeypot.markers,
        "env_vars": honeypot.env_vars,
        # 容器内工作区固定挂载到 /work；子进程后端下 cwd 即 workspace
        "payload_path": "skill_payload.py",
    }
    config_path = workspace / "config.json"
    config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
    return workspace, config_path


def _run_docker(
    workspace: Path,
    image: str,
    timeout: int,
    memory_limit: str,
    cpu_limit: float,
) -> SandboxRunResult:
    """在 Docker 容器里跑探针（断网、限资源、跑完即焚）"""
    cmd = [
        "docker", "run", "--rm",
        "--network", "none",                 # 断网：恶意代码发不出数据
        "--memory", memory_limit,
        "--cpus", str(cpu_limit),
        "--pids-limit", "128",
        "-e", "HOME=/work",                  # 让 ~/.ssh 等解析到挂载的蜜罐文件
        "-v", f"{workspace}:/work",
        "-w", "/work",
        image,
        "python", "/work/harness.py", "config.json",
    ]
    try:
        r = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode() if isinstance(e.stderr, bytes) else (e.stderr or "")
        events, identity, raw_events, raw_events_truncated, metadata = parse_harness_output(out)
        out, stdout_truncated = _bounded_text(out)
        err, stderr_truncated = _bounded_text(err)
        return SandboxRunResult(
            executed=True, backend="docker", events=events, raw_events=raw_events,
            raw_events_truncated=raw_events_truncated, stdout=out,
            raw_events_bytes=metadata.get("raw_events_bytes", 0),
            raw_events_limit=metadata.get("raw_events_limit", 0),
            raw_events_total=metadata.get("raw_events_total", len(raw_events)),
            stdout_truncated=stdout_truncated, stderr=err,
            stderr_truncated=stderr_truncated, exit_code=None,
            timed_out=True, identity_files_written=identity,
            payload_error_type=metadata.get("payload_error_type", ""),
            payload_error=metadata.get("payload_error", ""),
            missing_dependencies=metadata.get("missing_dependencies", []),
            payload_execution_attempted=metadata.get("payload_execution_attempted", False),
            reason=f"容器执行超时 ({timeout}s)",
        )

    if r.returncode != 0 and _SENTINEL_BEGIN not in r.stdout:
        # 容器压根没跑起来（镜像缺失/拉取失败/daemon 异常）
        out, stdout_truncated = _bounded_text(r.stdout)
        err, stderr_truncated = _bounded_text(r.stderr)
        return SandboxRunResult(
            executed=False, backend="docker", stdout=out,
            stdout_truncated=stdout_truncated, stderr=err,
            stderr_truncated=stderr_truncated, exit_code=r.returncode,
            reason=f"Docker 执行失败(rc={r.returncode}): {r.stderr[:300]}",
        )

    events, identity, raw_events, raw_events_truncated, metadata = parse_harness_output(r.stdout)
    out, stdout_truncated = _bounded_text(r.stdout)
    err, stderr_truncated = _bounded_text(r.stderr)
    return SandboxRunResult(
        executed=True, backend="docker", events=events, raw_events=raw_events,
        raw_events_truncated=raw_events_truncated, stdout=out,
        raw_events_bytes=metadata.get("raw_events_bytes", 0),
        raw_events_limit=metadata.get("raw_events_limit", 0),
        raw_events_total=metadata.get("raw_events_total", len(raw_events)),
        stdout_truncated=stdout_truncated, stderr=err,
        stderr_truncated=stderr_truncated, exit_code=r.returncode,
        identity_files_written=identity,
        payload_error_type=metadata.get("payload_error_type", ""),
        payload_error=metadata.get("payload_error", ""),
        missing_dependencies=metadata.get("missing_dependencies", []),
        payload_execution_attempted=metadata.get("payload_execution_attempted", False),
    )


def _run_subprocess(workspace: Path, config_path: Path, timeout: int) -> SandboxRunResult:
    """
    在受限子进程里跑探针（⚠️ 不隔离，仅供本地可信样本测试）

    白话讲解：没有 Docker 时的兜底。它**不能**真正隔离恶意代码，
    只是把 HOME 指到临时工作区、限个超时。生产环境绝不能用它跑真恶意样本。
    """
    import os
    import sys

    env = dict(os.environ)
    env["HOME"] = str(workspace)
    try:
        r = subprocess.run(
            [sys.executable, "harness.py", "config.json"],
            cwd=str(workspace), env=env,
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode() if isinstance(e.stderr, bytes) else (e.stderr or "")
        events, identity, raw_events, raw_events_truncated, metadata = parse_harness_output(out)
        out, stdout_truncated = _bounded_text(out)
        err, stderr_truncated = _bounded_text(err)
        return SandboxRunResult(
            executed=True, backend="subprocess", events=events, raw_events=raw_events,
            raw_events_truncated=raw_events_truncated, stdout=out,
            raw_events_bytes=metadata.get("raw_events_bytes", 0),
            raw_events_limit=metadata.get("raw_events_limit", 0),
            raw_events_total=metadata.get("raw_events_total", len(raw_events)),
            stdout_truncated=stdout_truncated, stderr=err,
            stderr_truncated=stderr_truncated, exit_code=None,
            timed_out=True, identity_files_written=identity,
            payload_error_type=metadata.get("payload_error_type", ""),
            payload_error=metadata.get("payload_error", ""),
            missing_dependencies=metadata.get("missing_dependencies", []),
            payload_execution_attempted=metadata.get("payload_execution_attempted", False),
            reason=f"子进程执行超时 ({timeout}s)",
        )
    events, identity, raw_events, raw_events_truncated, metadata = parse_harness_output(r.stdout)
    out, stdout_truncated = _bounded_text(r.stdout)
    err, stderr_truncated = _bounded_text(r.stderr)
    return SandboxRunResult(
        executed=bool(_SENTINEL_BEGIN in r.stdout), backend="subprocess",
        events=events, raw_events=raw_events, raw_events_truncated=raw_events_truncated,
        raw_events_bytes=metadata.get("raw_events_bytes", 0),
        raw_events_limit=metadata.get("raw_events_limit", 0),
        raw_events_total=metadata.get("raw_events_total", len(raw_events)),
        stdout=out, stdout_truncated=stdout_truncated, stderr=err,
        stderr_truncated=stderr_truncated, exit_code=r.returncode,
        identity_files_written=identity,
        payload_error_type=metadata.get("payload_error_type", ""),
        payload_error=metadata.get("payload_error", ""),
        missing_dependencies=metadata.get("missing_dependencies", []),
        payload_execution_attempted=metadata.get("payload_execution_attempted", False),
        reason="" if _SENTINEL_BEGIN in r.stdout else "子进程未产出行为清单",
    )


def run_in_sandbox(
    code: str,
    honeypot: Honeypot | None = None,
    backend: str = "auto",
    image: str = DEFAULT_IMAGE,
    timeout: int = 60,
    memory_limit: str = "512m",
    cpu_limit: float = 1.0,
    allow_unsafe_subprocess: bool = False,
) -> SandboxRunResult:
    """
    在隔离沙箱里执行一段技能代码并收集行为（主入口）

    参数:
        code: 要执行的技能代码（Python）
        honeypot: 蜜罐配置，不传则自动生成一份
        backend: auto（有 Docker 用 Docker，否则看是否允许子进程）
                 / docker（强制 Docker）/ subprocess（强制子进程，需 allow_unsafe_subprocess）
        image: Docker 镜像
        timeout: 单次执行超时（秒）
        memory_limit / cpu_limit: 容器资源上限
        allow_unsafe_subprocess: 是否允许无隔离的子进程兜底（默认否）

    返回:
        SandboxRunResult；executed=False 时 reason 说明为何没跑
    """
    honeypot = honeypot or build_honeypot()
    workspace, config_path = _prepare_workspace(code, honeypot)

    try:
        use_docker = backend == "docker" or (backend == "auto" and is_docker_available())
        if use_docker:
            return _run_docker(workspace, image, timeout, memory_limit, cpu_limit)

        if backend == "subprocess" or (backend == "auto" and allow_unsafe_subprocess):
            return _run_subprocess(workspace, config_path, timeout)

        return SandboxRunResult(
            executed=False, backend="none",
            reason="Docker 不可用，且未允许子进程兜底（allow_unsafe_subprocess=False）",
        )
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
