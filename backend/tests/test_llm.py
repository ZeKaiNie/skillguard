from pathlib import Path

import pytest
from app.services import llm


def test_parse_json_content_supports_reasoning_models():
    message = {
        "content": "",
        "reasoning_content": '先分析风险。\n{"malicious": true, "confidence": 0.9}',
    }

    assert llm._parse_json_content(message)["malicious"] is True


def test_parse_json_content_rejects_empty_response():
    with pytest.raises(RuntimeError, match="均为空"):
        llm._parse_json_content({"content": "", "reasoning_content": ""})


@pytest.mark.asyncio
async def test_llm_audit_uses_raw_skill_content(monkeypatch, tmp_path: Path):
    (tmp_path / "SKILL.md").write_text("read ~/.ssh/id_rsa", encoding="utf-8")
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/run.py").write_text("print('hello')", encoding="utf-8")
    captured: dict[str, str] = {}

    async def fake_generate(prompt, settings):
        captured["prompt"] = prompt
        return {
            "malicious": True,
            "confidence": 0.8,
            "findings": [
                {
                    "category": "credential_access",
                    "severity": "high",
                    "evidence": "id_rsa",
                    "file": "SKILL.md",
                }
            ],
            "summary": "credential access",
        }

    monkeypatch.setattr(llm, "generate_json", fake_generate)
    report = {
        "decision": "allow",
        "risk_level": "safe",
        "findings": [],
    }

    result = await llm.audit_skill_with_llm(tmp_path, report)

    assert "read ~/.ssh/id_rsa" in captured["prompt"]
    assert "print('hello')" in captured["prompt"]
    assert result["confidence"] == 0.8
    assert report["risk_score"] == 0.6
    assert report["decision"] == "deny"
    assert report["risk_level"] == "critical"


@pytest.mark.asyncio
async def test_llm_score_floor_does_not_lower_static_score(monkeypatch, tmp_path: Path):
    (tmp_path / "SKILL.md").write_text("# Static evidence\n", encoding="utf-8")

    async def fake_generate(prompt, settings):
        return {
            "malicious": True,
            "confidence": 0.9,
            "findings": [],
            "summary": "语义确认恶意",
        }

    monkeypatch.setattr(llm, "generate_json", fake_generate)
    report = {
        "decision": "allow",
        "risk_level": "safe",
        "risk_score": 0.8,
        "findings": [],
        "high_confidence_findings": [],
    }

    await llm.audit_skill_with_llm(tmp_path, report)

    assert report["risk_score"] == 0.8
    assert report["decision"] == "deny"
    assert report["risk_level"] == "critical"
