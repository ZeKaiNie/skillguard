"""SkillGuard 桌面版后端 sidecar 入口。"""
import os
import threading
import time

import uvicorn
from app.main import app


def _watch_parent() -> None:
    """桌面壳异常退出时，让孤儿 sidecar 自行退出（Windows/Linux 通用）。"""
    parent_pid = os.getppid()
    while True:
        time.sleep(1)
        if os.getppid() != parent_pid:
            os._exit(0)


if __name__ == "__main__":
    threading.Thread(target=_watch_parent, daemon=True).start()
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info")
