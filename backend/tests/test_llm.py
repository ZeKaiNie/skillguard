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


def test_response_usage_keeps_token_counters_only():
    payload = {
        "usage": {
            "prompt_tokens": 12,
            "completion_tokens": 8,
            "total_tokens": 20,
            "cached_tokens": 4,
        }
    }

    assert llm._response_usage(payload) == {
        "prompt_tokens": 12,
        "completion_tokens": 8,
        "total_tokens": 20,
    }


def test_usage_summary_distinguishes_missing_usage_from_zero_tokens():
    record = llm.usage_record("audit", llm.LLMSettings(model="audit-model"), {})

    assert record == {
        "role": "audit",
        "model": "audit-model",
        "usage_missing": True,
    }
    assert llm.usage_summary([record])["total"] == {
        "calls": 1,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "usage_missing_calls": 1,
    }


def test_response_usage_keeps_dashscope_token_details():
    payload = {
        "usage": {
            "prompt_tokens": 12,
            "completion_tokens": 8,
            "total_tokens": 20,
            "completion_tokens_details": {"reasoning_tokens": 6},
            "prompt_tokens_details": {"cached_tokens": 3},
        }
    }

    assert llm._response_usage(payload) == {
        "prompt_tokens": 12,
        "completion_tokens": 8,
        "total_tokens": 20,
        "reasoning_tokens": 6,
        "cached_tokens": 3,
    }


def test_response_usage_missing_details_does_not_fabricate_values():
    payload = {
        "usage": {
            "prompt_tokens": 12,
            "completion_tokens": 8,
            "total_tokens": 20,
        }
    }

    assert "reasoning_tokens" not in llm._response_usage(payload)
    assert "cached_tokens" not in llm._response_usage(payload)


@pytest.mark.asyncio
async def test_generate_json_exposes_response_usage(monkeypatch):
    class FakeResponse:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {
                "choices": [{"message": {"content": '{"summary":"ok"}'}}],
                "usage": {
                    "prompt_tokens": 12,
                    "completion_tokens": 8,
                    "total_tokens": 20,
                },
            }

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

        async def post(self, *_args, **_kwargs):
            return FakeResponse()

    monkeypatch.setattr(llm.httpx, "AsyncClient", lambda **_kwargs: FakeClient())

    result = await llm.generate_json(
        "prompt",
        llm.LLMSettings(api_key="key"),
    )

    assert result["_usage"] == {
        "prompt_tokens": 12,
        "completion_tokens": 8,
        "total_tokens": 20,
    }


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
            "_usage": {
                "prompt_tokens": 10,
                "completion_tokens": 5,
                "total_tokens": 15,
            },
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
    assert report["llm_raw_output"]["summary"] == "credential access"
    assert report["llm_usage"] == [
        {
            "role": "audit",
            "model": "deepseek-v4-pro",
            "prompt_tokens": 10,
            "completion_tokens": 5,
            "total_tokens": 15,
            "usage_missing": False,
        }
    ]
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
