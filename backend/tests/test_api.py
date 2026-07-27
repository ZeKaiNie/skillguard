import httpx
from app.core.config import LLMSettings
from app.core.db import engine
from app.main import app
from app.models.db import Skill
from app.routers import providers as providers_router
from app.routers import settings as settings_router
from fastapi.testclient import TestClient
from sqlmodel import Session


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


def test_discovery_same_name_without_installation_remains_unmanaged(monkeypatch, tmp_path):
    skill = Skill(name="same-name", local_path=str(tmp_path / "library-copy"))
    with Session(engine) as session:
        session.add(skill)
        session.commit()
        skill_id = skill.id

    node_path = tmp_path / "agent-skills" / "same-name"
    monkeypatch.setattr(
        providers_router,
        "discover_providers",
        lambda: [
            {
                "provider": "antigravity",
                "discovery_nodes": [
                    {
                        "node_id": "stable-node",
                        "name": "same-name",
                        "path": str(node_path),
                    }
                ],
            }
        ],
    )
    try:
        with TestClient(app) as client:
            response = client.get("/api/providers")
        assert response.status_code == 200
        node = response.json()[0]["discovery_nodes"][0]
        assert node["state"] == "unmanaged"
        assert node["installed"] is False
        assert node["skill_id"] is None
    finally:
        with Session(engine) as session:
            existing = session.get(Skill, skill_id)
            if existing:
                session.delete(existing)
                session.commit()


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


def test_masked_judge_api_key_is_not_saved(monkeypatch):
    current = LLMSettings(
        api_key="audit-key",
        judge_base_url="https://judge.example/v1",
        judge_model="judge-model",
        judge_api_key="judge-secret",
    )
    saved: list[LLMSettings] = []
    monkeypatch.setattr(settings_router, "load_settings", lambda: current)
    monkeypatch.setattr(settings_router, "save_settings", lambda value: saved.append(value) or value)

    with TestClient(app) as client:
        response = client.put(
            "/api/settings",
            json={
                "base_url": current.base_url,
                "model": current.model,
                "judge_base_url": current.judge_base_url,
                "judge_model": current.judge_model,
                "judge_api_key": "judg...cret",
            },
        )

    assert response.status_code == 200
    assert saved[0].judge_api_key == "judge-secret"
    assert response.json()["judge_api_key_configured"] is True


def test_real_api_key_containing_ellipsis_is_saved(monkeypatch):
    current = LLMSettings(api_key="old-secret")
    saved: list[LLMSettings] = []
    monkeypatch.setattr(settings_router, "load_settings", lambda: current)
    monkeypatch.setattr(settings_router, "save_settings", lambda value: saved.append(value) or value)

    with TestClient(app) as client:
        response = client.put(
            "/api/settings",
            json={
                "base_url": current.base_url,
                "model": current.model,
                "api_key": "real...key",
            },
        )

    assert response.status_code == 200
    assert saved[0].api_key == "real...key"
    assert response.json()["api_key_configured"] is True


def test_empty_api_key_is_reported_as_unconfigured(monkeypatch):
    current = LLMSettings(api_key="")
    saved: list[LLMSettings] = []
    monkeypatch.setattr(settings_router, "load_settings", lambda: current)
    monkeypatch.setattr(settings_router, "save_settings", lambda value: saved.append(value) or value)

    with TestClient(app) as client:
        response = client.put(
            "/api/settings",
            json={
                "base_url": current.base_url,
                "model": current.model,
                "api_key": "",
            },
        )

    assert response.status_code == 200
    assert saved[0].api_key == ""
    assert response.json()["api_key_configured"] is False


def test_masked_short_key_with_empty_old_value_stays_unconfigured(monkeypatch):
    current = LLMSettings(api_key="")
    saved: list[LLMSettings] = []
    monkeypatch.setattr(settings_router, "load_settings", lambda: current)
    monkeypatch.setattr(settings_router, "save_settings", lambda value: saved.append(value) or value)

    with TestClient(app) as client:
        response = client.put(
            "/api/settings",
            json={
                "base_url": current.base_url,
                "model": current.model,
                "api_key": "***",
            },
        )

    assert response.status_code == 200
    assert saved[0].api_key == ""
    assert response.json()["api_key_configured"] is False


def test_save_then_status_reflects_key_immediately(monkeypatch, tmp_path):
    from app.core import config

    config_dir = tmp_path / ".skillguard"
    monkeypatch.setattr(config, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(config, "CONFIG_FILE", config_dir / "config.json")

    with TestClient(app) as client:
        response = client.put(
            "/api/settings",
            json={
                "base_url": "https://api.deepseek.com",
                "model": "deepseek-v4-pro",
                "api_key": "test-key-without-secret",
            },
        )
        status = client.get("/api/system/status")

    assert response.status_code == 200
    assert response.json()["api_key_configured"] is True
    assert status.json()["llm_configured"] is True


def test_test_connection_reports_missing_key(monkeypatch):
    monkeypatch.setattr(settings_router, "load_settings", lambda: LLMSettings(api_key=""))

    with TestClient(app) as client:
        response = client.post(
            "/api/settings/test-connection",
            json={
                "base_url": "https://api.deepseek.com",
                "model": "deepseek-v4-pro",
            },
        )

    assert response.status_code == 200
    assert response.json() == {
        "ok": False,
        "message": "未配置 LLM API key",
        "error_type": "configuration",
        "http_status": None,
    }


def test_test_connection_reports_http_status_without_response_body(monkeypatch):
    async def fake_test_connection(_settings):
        request = httpx.Request("POST", "https://api.deepseek.com/chat/completions")
        response = httpx.Response(401, request=request, json={"error": {"message": "bad key"}})
        raise httpx.HTTPStatusError("unauthorized", request=request, response=response)

    monkeypatch.setattr(settings_router, "load_settings", lambda: LLMSettings(api_key="secret"))
    monkeypatch.setattr(settings_router, "test_connection", fake_test_connection)

    with TestClient(app) as client:
        response = client.post(
            "/api/settings/test-connection",
            json={
                "base_url": "https://api.deepseek.com",
                "model": "deepseek-v4-pro",
            },
        )

    assert response.status_code == 200
    assert response.json()["http_status"] == 401
    assert response.json()["message"] == "LLM 返回 HTTP 401: bad key"
