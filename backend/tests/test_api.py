from app.core.config import LLMSettings
from app.main import app
from app.routers import settings as settings_router
from fastapi.testclient import TestClient


def test_health_and_cors():
    with TestClient(app) as client:
        response = client.get(
            "/api/health",
            headers={"Origin": "http://localhost:5173"},
        )
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"

    with TestClient(app) as client:
        desktop_response = client.get(
            "/api/health",
            headers={"Origin": "http://tauri.localhost"},
        )
    assert desktop_response.headers["access-control-allow-origin"] == "http://tauri.localhost"


def test_system_status(monkeypatch):
    monkeypatch.setattr("app.routers.system.is_docker_available", lambda: True)
    monkeypatch.setattr(
        "app.routers.system.load_settings",
        lambda: LLMSettings(api_key="configured"),
    )

    with TestClient(app) as client:
        response = client.get("/api/system/status")

    assert response.status_code == 200
    assert response.json() == {"docker_available": True, "llm_configured": True}


def test_skill_detail_and_delete_return_not_found():
    with TestClient(app) as client:
        assert client.get("/api/skills/999999999").status_code == 404
        assert client.delete("/api/skills/999999999").status_code == 404


def test_masked_api_key_is_not_saved(monkeypatch):
    current = LLMSettings(base_url="https://old.example/v1", model="old-model", api_key="secret-key")
    saved: list[LLMSettings] = []
    monkeypatch.setattr(settings_router, "load_settings", lambda: current)
    monkeypatch.setattr(settings_router, "save_settings", lambda value: saved.append(value) or value)

    with TestClient(app) as client:
        response = client.put(
            "/api/settings",
            json={"base_url": "https://new.example/v1", "model": "new-model", "api_key": "secr...-key"},
        )

    assert response.status_code == 200
    assert saved[0].api_key == "secret-key"
