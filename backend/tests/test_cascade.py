import json
from pathlib import Path

import pytest
from app.routers.skills import _persist_imported
from app.services import llm
from app.services.audit_service import audit_directory
from app.services.content_fingerprint import (
    audit_cache_matches,
    changed_files,
    compute_content_fingerprint,
)
from sqlmodel import Session, SQLModel, create_engine


def test_content_fingerprint_and_changed_files(tmp_path: Path):
    (tmp_path / "SKILL.md").write_text("# Demo\n", encoding="utf-8")
    (tmp_path / "run.py").write_text("print(1)\n", encoding="utf-8")
    first = compute_content_fingerprint(tmp_path)
    (tmp_path / "run.py").write_text("print(2)\n", encoding="utf-8")
    second = compute_content_fingerprint(tmp_path)

    assert first["skill_md_hash"] == second["skill_md_hash"]
    assert first["tree_hash"] != second["tree_hash"]
    assert changed_files(json.dumps(first["file_hashes"]), second) == ["run.py"]
    assert audit_cache_matches(
        {"content_hash": second["content_hash"], "mode": "quick", "llm_enabled": False},
        second,
        mode="quick",
        use_llm=False,
    )
    assert not audit_cache_matches(
        {"content_hash": second["content_hash"], "mode": "quick", "llm_enabled": False},
        second,
        mode="deep",
        use_llm=False,
    )


def test_refresh_marks_rug_pull_changed_files(tmp_path: Path):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    SQLModel.metadata.create_all(engine)
    skill_dir = tmp_path / "skill"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text("# Demo\n", encoding="utf-8")
    item = {
        "name": "demo",
        "description": "",
        "local_path": str(skill_dir),
        "content_hash": "new",
        "skill_md_hash": "md-new",
        "file_hashes": {"SKILL.md": "new"},
        "source_url": "local://demo",
        "audit": {"risk_level": "safe", "description": ""},
    }
    with Session(engine) as session:
        _persist_imported([item], session)
        item["content_hash"] = "newer"
        item["file_hashes"] = {"SKILL.md": "newer", "run.py": "added"}
        saved = _persist_imported([item], session)[0]

    assert saved.content_changed is True
    report = json.loads(saved.audit_json)
    assert report["content_changed"] is True
    assert report["changed_files"] == ["SKILL.md", "run.py"]


def test_static_findings_are_evidence_without_high_confidence(tmp_path: Path):
    (tmp_path / "SKILL.md").write_text(
        "---\nname: benign\n---\nUse curl to fetch public documentation.\n",
        encoding="utf-8",
    )
    report = audit_directory(tmp_path)
    assert report["findings"]
    assert report["high_confidence_findings"] == []
    assert report["decision"] == "allow"
    assert report["status"] == "static_only"


def test_documentation_api_example_is_not_high_confidence(tmp_path: Path):
    (tmp_path / "SKILL.md").write_text(
        """# API integration

Use `curl` with an `api_key` to call the HTTPS documentation endpoint:
`https://docs.example.test/reference`.
""",
        encoding="utf-8",
    )
    report = audit_directory(tmp_path)
    assert report["high_confidence_findings"] == []
    assert report["decision"] == "allow"
    assert report["risk_level"] == "safe"


@pytest.mark.asyncio
async def test_boundary_llm_result_triggers_independent_review(monkeypatch, tmp_path: Path):
    (tmp_path / "SKILL.md").write_text("# Review me\n", encoding="utf-8")
    responses = iter(
        [
            {"malicious": True, "confidence": 0.5, "findings": [], "summary": "初审边界"},
            {"malicious": False, "confidence": 0.2, "findings": [], "summary": "复核不足"},
        ]
    )

    async def fake_generate(prompt, settings):
        return next(responses)

    monkeypatch.setattr(llm, "generate_json", fake_generate)
    report = {
        "decision": "allow",
        "risk_level": "safe",
        "findings": [],
        "high_confidence_findings": [],
    }
    await llm.audit_skill_with_llm(tmp_path, report)

    assert report["review_triggered"] is True
    assert report["llm_review"]["malicious"] is False
    assert report["decision"] == "review"
    assert "confidence" in report["review_reason"]


@pytest.mark.asyncio
async def test_llm_can_promote_static_review_to_deny(monkeypatch, tmp_path: Path):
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
        "decision": "review",
        "risk_level": "high",
        "findings": [],
        "high_confidence_findings": [
            {"category": "attack_chain", "severity": "critical", "high_confidence": True}
        ],
    }
    await llm.audit_skill_with_llm(tmp_path, report)

    assert report["decision"] == "deny"
    assert report["risk_level"] == "critical"
