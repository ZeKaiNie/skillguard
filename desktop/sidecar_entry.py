"""SkillGuard 桌面版后端 sidecar 入口。"""
import os
import threading
import time

import uvicorn
from app.main import app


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
    import sys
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
        print(f"无法打开桌面壳父进程句柄: {error}", file=sys.stderr, flush=True)
        os._exit(1)

    try:
        while True:
            result = kernel32.WaitForSingleObject(handle, 1000)
            if result == wait_object_0:
                os._exit(0)
            if result == wait_failed:
                error = ctypes.WinError(ctypes.get_last_error())
                print(f"等待桌面壳父进程失败: {error}", file=sys.stderr, flush=True)
                os._exit(1)
    finally:
        kernel32.CloseHandle(handle)


if __name__ == "__main__":
    watcher = _watch_parent_windows if os.name == "nt" else _watch_parent_unix
    threading.Thread(target=watcher, daemon=True).start()
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info")
