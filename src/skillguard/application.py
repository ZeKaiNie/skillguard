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
    """Compose the HTTP API and bundled workbench without external services.

    The API application is the application returned to ASGI. Keeping the same app
    preserves its exception handlers, middleware, lifespan, and streaming responses.
    """
    if store is None:
        root = Path(data_dir).expanduser().resolve() if data_dir else default_data_dir()
        root.mkdir(parents=True, exist_ok=True)
        store = SQLiteStore(root / "skillguard.sqlite3")

    from skillguard.http_api import create_api

    app = create_api(store=store, version=__version__)
    if not isinstance(app, FastAPI):
        raise TypeError("create_api must return the composed FastAPI application")

    @app.get("/health", include_in_schema=False)
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    # Keep the bundle inside the importable package so wheel installs include the
    # same workbench that source checkouts serve. Vite writes here during release builds.
    dist = Path(__file__).resolve().parent / "web_dist"
    index_path = dist / "index.html"
    if index_path.is_file():
        assets = dist / "assets"
        if assets.is_dir():
            app.mount("/assets", StaticFiles(directory=assets), name="assets")

        @app.get("/", include_in_schema=False)
        async def index() -> FileResponse:
            return FileResponse(index_path)

        @app.get("/{path:path}", include_in_schema=False)
        async def spa_fallback(path: str) -> FileResponse:
            # An unknown API path must remain an API 404 instead of returning HTML.
            if path == "api" or path.startswith("api/"):
                from fastapi import HTTPException

                raise HTTPException(status_code=404, detail="Not found")
            candidate = (dist / path).resolve()
            if candidate.is_relative_to(dist.resolve()) and candidate.is_file():
                return FileResponse(candidate)
            return FileResponse(index_path)

    app.state.store = store
    return app
