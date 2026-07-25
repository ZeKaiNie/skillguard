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

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [ctypes.c_uint, ctypes.c_bool, ctypes.c_uint]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    kernel32.WaitForSingleObject.restype = ctypes.c_uint
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_bool

    wait_object_0 = 0x00000000
    wait_failed = 0xFFFFFFFF
    synchronize = 0x00100000
    parent_pid = os.getppid()
    handle = kernel32.OpenProcess(synchronize, False, parent_pid)
    if not handle:
        return

    try:
        while True:
            result = kernel32.WaitForSingleObject(handle, 1000)
            if result == wait_object_0:
                os._exit(0)
            if result == wait_failed:
                return
    finally:
        kernel32.CloseHandle(handle)


if __name__ == "__main__":
    watcher = _watch_parent_windows if os.name == "nt" else _watch_parent_unix
    threading.Thread(target=watcher, daemon=True).start()
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info")
