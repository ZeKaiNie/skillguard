"""Command-line entry point for ``uv run skillguard``."""
from __future__ import annotations

import argparse
import os

import uvicorn


def main() -> None:
    parser = argparse.ArgumentParser(prog="skillguard", description="Run the local SkillGuard workbench")
    parser.add_argument("--host", default=os.environ.get("SKILLGUARD_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("SKILLGUARD_PORT", "8765")))
    args = parser.parse_args()
    uvicorn.run("skillguard.application:create_app", factory=True, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
