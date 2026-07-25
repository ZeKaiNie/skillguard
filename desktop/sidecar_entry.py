"""SkillGuard 桌面版后端 sidecar 入口。"""
import logging
import logging.handlers
import os
import sys
import threading
import time
from pathlib import Path

import uvicorn


def _log_directory() -> Path:
    configured = os.environ.get("SKILLGUARD_LOG_DIR")
    if configured:
        return Path(configured).expanduser()
    if os.name == "nt":
        root = os.environ.get("APPDATA") or (Path.home() / "AppData/Roaming")
        return Path(root) / "SkillGuard/logs"
    if sys.platform == "darwin":
        return Path.home() / "Library/Logs/SkillGuard"
    root = os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local/state")
    return Path(root) / "skillguard/logs"


def _configure_logging() -> Path:
    log_directory = _log_directory()
    log_directory.mkdir(parents=True, exist_ok=True)
    log_path = log_directory / "sidecar.log"
    handler = logging.handlers.RotatingFileHandler(
        log_path,
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )

    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(logging.INFO)
    root.addHandler(handler)
    for name in ("skillguard", "uvicorn", "uvicorn.error", "uvicorn.access", "uvicorn.asgi"):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.setLevel(logging.INFO)
        logger.propagate = True

    if sys.stdout is None:
        sys.stdout = _LogStream(logging.INFO)
    if sys.stderr is None:
        sys.stderr = _LogStream(logging.ERROR)
    logging.getLogger("skillguard.sidecar").info("sidecar logging initialized: %s", log_path)
    return log_path


class _LogStream:
    def __init__(self, level: int):
        self._level = level
        self.encoding = "utf-8"

    def write(self, message: str) -> int:
        original_length = len(message)
        message = message.rstrip()
        if message:
            logging.getLogger("skillguard.stdout").log(self._level, message)
        return original_length

    def flush(self) -> None:
        for handler in logging.getLogger().handlers:
            handler.flush()


def _watch_parent_unix() -> None:
    """桌面壳异常退出时，让孤儿 sidecar 自行退出。"""
    parent_pid = os.getppid()
    while True:
        time.sleep(1)
        if os.getppid() != parent_pid:
            os._exit(0)


def _watch_parent_windows() -> None:
    """通过父进程句柄等待桌面壳退出。"""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    wait_object_0 = 0x00000000
    wait_failed = 0xFFFFFFFF
    process_query_limited_information = 0x1000
    synchronize = 0x00100000
    configured_pid = os.environ.get("SKILLGUARD_PARENT_PID")
    parent_pid = int(configured_pid) if configured_pid else os.getppid()
    handle = kernel32.OpenProcess(
        process_query_limited_information | synchronize,
        False,
        parent_pid,
    )
    if not handle:
        error = ctypes.WinError(ctypes.get_last_error())
        logging.getLogger("skillguard.sidecar").error("无法打开桌面壳父进程句柄: %s", error)
        os._exit(1)

    try:
        while True:
            result = kernel32.WaitForSingleObject(handle, 1000)
            if result == wait_object_0:
                os._exit(0)
            if result == wait_failed:
                error = ctypes.WinError(ctypes.get_last_error())
                logging.getLogger("skillguard.sidecar").error("等待桌面壳父进程失败: %s", error)
                os._exit(1)
    finally:
        kernel32.CloseHandle(handle)


def main() -> None:
    _configure_logging()
    try:
        from app.main import app
    except Exception:
        logging.getLogger("skillguard.sidecar").exception("后端应用初始化失败")
        raise
    from app.core.config import log_settings_diagnostic

    log_settings_diagnostic()

    watcher = _watch_parent_windows if os.name == "nt" else _watch_parent_unix
    threading.Thread(target=watcher, daemon=True).start()
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info", log_config=None)


if __name__ == "__main__":
    main()
