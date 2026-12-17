"""Composition root for the loopback SkillGuard server."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from skillguard import __version__
from skillguard.storage import SQLiteStore


def default_data_dir() -> Path:
    configured = os.environ.get("SKILLGUARD_DATA_DIR")
    if configured:
        return Path(configured).expanduser().resolve()
    return (Path.home() / ".local" / "share" / "skillguard").resolve()


def create_app(*, store: Any | None = None, data_dir: str | Path | None = None) -> FastAPI:
    """Compose HTTP API and static UI without contacting external services.

    Store injection keeps API tests isolated; normal runs persist under the user data
    directory and bind to loopback in ``__main__``.
    """
    if store is None:
        root = Path(data_dir).expanduser().resolve() if data_dir else default_data_dir()
        root.mkdir(parents=True, exist_ok=True)
        store = SQLiteStore(root / "skillguard.sqlite3")

    from skillguard.http_api import create_api

    app = FastAPI(title="SkillGuard", version=__version__)
    api = create_api(store=store)
    if isinstance(api, FastAPI):
        for route in api.router.routes:
            app.router.routes.append(route)
    elif hasattr(api, "routes"):
        app.include_router(api)
    else:
        raise TypeError("create_api must return a FastAPI router or application")

    dist = Path(__file__).resolve().parents[2] / "web-dist"
    if dist.is_dir() and (dist / "index.html").is_file():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/", include_in_schema=False)
        async def index() -> FileResponse:
            return FileResponse(dist / "index.html")

        @app.get("/{path:path}", include_in_schema=False)
        async def spa_fallback(path: str) -> FileResponse:
            candidate = (dist / path).resolve()
            if candidate.is_relative_to(dist.resolve()) and candidate.is_file():
                return FileResponse(candidate)
            return FileResponse(dist / "index.html")

    @app.get("/health", include_in_schema=False)
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    app.state.store = store
    return app
