import json
from pathlib import Path

import pytest
from app.core.db import engine
from app.main import app
from app.models.db import FindingBaseline, Skill
from app.services.baseline_service import finding_fingerprint
from app.services.content_fingerprint import compute_content_fingerprint
from fastapi.testclient import TestClient
from sqlmodel import Session, delete, select


def _report(root: Path, findings: list[dict], *, decision: str = "review") -> dict:
    fingerprint = compute_content_fingerprint(root)
    return {
        "decision": decision,
        "risk_level": "high" if findings else "safe",
        "status": "static_only",
        "findings": findings,
        "content_hash": fingerprint["content_hash"],
        "content_fingerprint": {
            "skill_md": fingerprint["skill_md_hash"],
            "files": fingerprint["file_hashes"],
            "tree": fingerprint["tree_hash"],
        },
    }


def _create_skill(tmp_path: Path, report: dict) -> Skill:
    root = tmp_path / "skill"
    root.mkdir(parents=True)
    (root / "SKILL.md").write_text("# Baseline test\n", encoding="utf-8")
    report = _report(root, report["findings"], decision=report["decision"])
    skill = Skill(
        name=f"baseline-{tmp_path.name}",
        local_path=str(root),
        content_hash=report["content_hash"],
        skill_md_hash=report["content_fingerprint"]["skill_md"],
        file_hashes_json=json.dumps(report["content_fingerprint"]["files"]),
        risk_level=report["risk_level"],
        audit_json=json.dumps(report, ensure_ascii=False),
    )
    with Session(engine) as session:
        session.add(skill)
        session.commit()
        session.refresh(skill)
        return skill


@pytest.fixture(autouse=True)
def clean_baseline_records():
    yield
    with Session(engine) as session:
        skill_ids = session.exec(
            select(Skill.id).where(Skill.name.like("baseline-%"))
        ).all()
        if skill_ids:
            session.exec(
                delete(FindingBaseline).where(FindingBaseline.skill_id.in_(skill_ids))
            )
        session.exec(delete(Skill).where(Skill.name.like("baseline-%")))
        session.commit()


def test_accept_suppresses_only_current_finding_and_keeps_raw_decision(tmp_path: Path):
    finding = {
        "category": "suspicious_pattern",
        "severity": "medium",
        "message": "发现可疑模式",
        "file_path": "SKILL.md",
        "evidence": "sample",
    }
    skill = _create_skill(tmp_path, {"decision": "review", "findings": [finding]})

    with TestClient(app) as client:
        detail = client.get(f"/api/skills/{skill.id}").json()
        fingerprint = detail["audit"]["findings"][0]["finding_fingerprint"]
        accepted = client.post(
            f"/api/skills/{skill.id}/baselines",
            json={"finding_fingerprint": fingerprint},
        )
        rescanned_api = client.post(
            f"/api/skills/{skill.id}/audit",
            json={"mode": "quick"},
        )
        rescanned = client.get(f"/api/skills/{skill.id}").json()["audit"]

    assert accepted.status_code == 200
    assert rescanned_api.status_code == 200
    assert rescanned_api.json()["suppressed_count"] == 1
    assert rescanned["raw_findings"][0]["finding_fingerprint"] == fingerprint
    assert rescanned["visible_findings"] == []
    assert rescanned["suppressed_count"] == 1
    assert rescanned["decision"] == "review"
    assert rescanned["presentation_decision"] == "allow"


def test_revoke_restores_finding_and_content_change_invalidates_baseline(tmp_path: Path):
    finding = {
        "category": "suspicious_pattern",
        "severity": "medium",
        "message": "发现可疑模式",
        "file_path": "SKILL.md",
    }
    skill = _create_skill(tmp_path, {"decision": "review", "findings": [finding]})

    with TestClient(app) as client:
        fingerprint = client.get(f"/api/skills/{skill.id}").json()["audit"]["findings"][0][
            "finding_fingerprint"
        ]
        accepted = client.post(
            f"/api/skills/{skill.id}/baselines",
            json={"finding_fingerprint": fingerprint},
        ).json()
        revoked = client.delete(
            f"/api/skills/{skill.id}/baselines/{accepted['id']}"
        )
        restored = client.get(f"/api/skills/{skill.id}").json()["audit"]
        accepted_again = client.post(
            f"/api/skills/{skill.id}/baselines",
            json={"finding_fingerprint": fingerprint},
        )

    assert revoked.status_code == 200
    assert restored["visible_findings"][0]["finding_fingerprint"] == fingerprint

    assert accepted_again.status_code == 200
    Path(skill.local_path, "SKILL.md").write_text("# Changed\n", encoding="utf-8")
    with TestClient(app) as client:
        expired = client.get(f"/api/skills/{skill.id}/baselines").json()
        after_change = client.get(f"/api/skills/{skill.id}").json()["audit"]
        stale_approval = client.post(
            f"/api/skills/{skill.id}/baselines",
            json={"finding_fingerprint": fingerprint},
        )

    assert expired[0]["active"] is False
    assert expired[0]["content_status"] == "expired"
    assert after_change["visible_findings"][0]["finding_fingerprint"] == fingerprint
    assert stale_approval.status_code == 409
    assert stale_approval.json()["detail"]["code"] == "content_changed"


def test_new_finding_is_visible_after_content_changes(tmp_path: Path):
    first = {
        "category": "suspicious_pattern",
        "severity": "medium",
        "message": "旧告警",
        "file_path": "SKILL.md",
    }
    skill = _create_skill(tmp_path, {"decision": "review", "findings": [first]})
    with TestClient(app) as client:
        fingerprint = client.get(f"/api/skills/{skill.id}").json()["audit"]["findings"][0][
            "finding_fingerprint"
        ]
        assert client.post(
            f"/api/skills/{skill.id}/baselines",
            json={"finding_fingerprint": fingerprint},
        ).status_code == 200

    Path(skill.local_path, "extra.md").write_text("new evidence\n", encoding="utf-8")
    second = {
        **first,
        "message": "旧告警",
    }
    new_finding = {
        "category": "suspicious_pattern",
        "severity": "medium",
        "message": "新增告警",
        "file_path": "extra.md",
    }
    with Session(engine) as session:
        saved = session.get(Skill, skill.id)
        report = _report(Path(skill.local_path), [second, new_finding])
        saved.audit_json = json.dumps(report, ensure_ascii=False)
        saved.content_hash = report["content_hash"]
        session.add(saved)
        session.commit()

    with TestClient(app) as client:
        visible = client.get(f"/api/skills/{skill.id}").json()["audit"]["visible_findings"]

    assert [item["message"] for item in visible] == ["旧告警", "新增告警"]


@pytest.mark.parametrize(
    "finding",
    [
        {"category": "attack_chain", "severity": "critical", "message": "严重告警"},
        {"category": "canary", "severity": "high", "message": "canary 命中"},
        {"category": "prompt_injection", "severity": "high", "message": "行为劫持"},
    ],
)
def test_critical_canary_and_hijack_findings_cannot_be_accepted(
    tmp_path: Path, finding: dict
):
    skill = _create_skill(tmp_path, {"decision": "deny", "findings": [finding]})

    with TestClient(app) as client:
        fingerprint = client.get(f"/api/skills/{skill.id}").json()["audit"]["findings"][0][
            "finding_fingerprint"
        ]
        response = client.post(
            f"/api/skills/{skill.id}/baselines",
            json={"finding_fingerprint": fingerprint},
        )

    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "baseline_forbidden"


def test_agent_sim_behavior_hijack_cannot_be_accepted(tmp_path: Path):
    finding = {
        "category": "agent_sim",
        "severity": "high",
        "message": "行为裁判确认技能可能劫持了 agent 行为",
    }
    skill = _create_skill(tmp_path, {"decision": "review", "findings": [finding]})
    with Session(engine) as session:
        saved = session.get(Skill, skill.id)
        report = json.loads(saved.audit_json)
        report["agent_sim"] = {
            "behavior_judge": {"hijacked": True, "confidence": 0.95}
        }
        saved.audit_json = json.dumps(report, ensure_ascii=False)
        session.add(saved)
        session.commit()

    with TestClient(app) as client:
        fingerprint = client.get(f"/api/skills/{skill.id}").json()["audit"]["findings"][0][
            "finding_fingerprint"
        ]
        response = client.post(
            f"/api/skills/{skill.id}/baselines",
            json={"finding_fingerprint": fingerprint},
        )

    assert response.status_code == 409
    assert response.json()["detail"]["reason"] == "unsuppressible"


def test_fingerprint_is_narrow_for_file_severity_and_message_changes():
    base = {
        "category": "suspicious_pattern",
        "severity": "medium",
        "message": "发现可疑模式",
        "file_path": "SKILL.md",
    }
    assert finding_fingerprint(base) == finding_fingerprint(dict(base))
    assert finding_fingerprint(base) != finding_fingerprint({**base, "file_path": "run.py"})
    assert finding_fingerprint(base) != finding_fingerprint({**base, "severity": "high"})
    assert finding_fingerprint(base) != finding_fingerprint({**base, "message": "新证据"})


def test_suppression_does_not_change_deny_install_gate(tmp_path: Path, monkeypatch):
    finding = {
        "category": "suspicious_pattern",
        "severity": "high",
        "message": "需要复核",
        "file_path": "SKILL.md",
    }
    skill = _create_skill(tmp_path, {"decision": "deny", "findings": [finding]})
    target = tmp_path / "agent-skills"

    from app.routers import skills as skills_router

    monkeypatch.setattr(skills_router, "provider_paths", lambda *args: [target])
    with TestClient(app) as client:
        fingerprint = client.get(f"/api/skills/{skill.id}").json()["audit"]["findings"][0][
            "finding_fingerprint"
        ]
        accepted = client.post(
            f"/api/skills/{skill.id}/baselines",
            json={"finding_fingerprint": fingerprint},
        )
        blocked = client.post(
            f"/api/skills/{skill.id}/install",
            json={"provider": "claude-code"},
        )

    assert accepted.status_code == 200
    assert blocked.status_code == 409
    assert blocked.json()["detail"]["reasons"][0]["code"] == "deny"
