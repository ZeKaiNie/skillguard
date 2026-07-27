import json

from app.core import config


def test_default_llm_settings_use_deepseek_base_url():
    settings = config.LLMSettings()

    assert settings.base_url == "https://api.deepseek.com"
    assert settings.model == "deepseek-v4-pro"


def test_judge_settings_fall_back_to_audit_configuration():
    settings = config.LLMSettings(
        base_url="https://audit.example/v1",
        api_key="audit-key",
        model="audit-model",
    )

    judge = settings.for_judge()

    assert judge.base_url == settings.base_url
    assert judge.api_key == settings.api_key
    assert judge.model == settings.model


def test_judge_settings_override_audit_configuration():
    settings = config.LLMSettings(
        base_url="https://audit.example/v1",
        api_key="audit-key",
        model="audit-model",
        judge_base_url="https://judge.example/v1",
        judge_api_key="judge-key",
        judge_model="judge-model",
    )

    judge = settings.for_judge()

    assert judge.base_url == "https://judge.example/v1"
    assert judge.api_key == "judge-key"
    assert judge.model == "judge-model"


def test_load_settings_missing_file_returns_defaults_and_logs(monkeypatch, caplog, tmp_path):
    path = tmp_path / "missing.json"
    monkeypatch.setattr(config, "CONFIG_FILE", path)

    with caplog.at_level("INFO", logger="app.core.config"):
        settings = config.load_settings()

    assert settings.api_key == ""
    assert "配置文件不存在" in caplog.text


def test_load_settings_invalid_json_logs_and_returns_defaults(monkeypatch, caplog, tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{", encoding="utf-8")
    monkeypatch.setattr(config, "CONFIG_FILE", path)

    with caplog.at_level("ERROR", logger="app.core.config"):
        settings = config.load_settings()

    assert settings.api_key == ""
    assert "不是有效 JSON" in caplog.text


def test_load_settings_schema_error_logs_and_returns_defaults(monkeypatch, caplog, tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"api_key": 123}), encoding="utf-8")
    monkeypatch.setattr(config, "CONFIG_FILE", path)

    with caplog.at_level("ERROR", logger="app.core.config"):
        settings = config.load_settings()

    assert settings.api_key == ""
    assert "格式不符合要求" in caplog.text


def test_load_settings_permission_error_logs_and_returns_defaults(monkeypatch, caplog):
    class UnreadablePath:
        def exists(self):
            return True

        def read_text(self):
            raise PermissionError("denied")

        def __str__(self):
            return "unreadable-config.json"

    monkeypatch.setattr(config, "CONFIG_FILE", UnreadablePath())

    with caplog.at_level("ERROR", logger="app.core.config"):
        settings = config.load_settings()

    assert settings.api_key == ""
    assert "无权限读取" in caplog.text


def test_save_settings_permission_error_logs(monkeypatch, caplog):
    class UnwritablePath:
        def mkdir(self, **_kwargs):
            raise PermissionError("denied")

        def __str__(self):
            return "unwritable-config"

    monkeypatch.setattr(config, "CONFIG_DIR", UnwritablePath())

    with caplog.at_level("ERROR", logger="app.core.config"):
        try:
            config.save_settings(config.LLMSettings(api_key="test"))
        except PermissionError:
            pass
        else:
            raise AssertionError("expected PermissionError")

    assert "无权限写入" in caplog.text
