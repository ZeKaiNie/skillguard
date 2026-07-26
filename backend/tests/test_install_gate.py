import json
from pathlib import Path

import pytest
from app.core.db import engine
from app.main import app
from app.models.db import Installation, InstallationGroup, Skill
from app.routers import skills as skills_router
from app.services.content_fingerprint import compute_content_fingerprint
from fastapi.testclient import TestClient
from sqlmodel import Session, delete, select


def _report(root: Path, *, decision: str = "allow", risk_level: str = "safe") -> dict:
    fingerprint = compute_content_fingerprint(root)
    return {
        "decision": decision,
        "risk_level": risk_level,
        "status": "static_only",
        "content_hash": fingerprint["content_hash"],
        "content_fingerprint": {
            "skill_md": fingerprint["skill_md_hash"],
            "files": fingerprint["file_hashes"],
            "tree": fingerprint["tree_hash"],
        },
    }


def _create_skill(
    tmp_path: Path,
    report: dict | None = None,
    *,
    decision: str = "allow",
    risk_level: str = "safe",
) -> Skill:
    root = tmp_path / "skill"
    root.mkdir(parents=True, exist_ok=True)
    (root / "SKILL.md").write_text("# Install gate test\n", encoding="utf-8")
    report = _report(root, decision=decision, risk_level=risk_level) if report is None else report
    skill = Skill(
        name=f"install-gate-{tmp_path.name}",
        local_path=str(root),
        content_hash=report.get("content_hash", ""),
        skill_md_hash=report.get("content_fingerprint", {}).get("skill_md", ""),
        file_hashes_json=json.dumps(report.get("content_fingerprint", {}).get("files", {})),
        risk_level=report.get("risk_level", "unknown"),
        audit_json=json.dumps(report),
    )
    with Session(engine) as session:
        session.add(skill)
        session.commit()
        session.refresh(skill)
        return skill


@pytest.fixture(autouse=True)
def clean_install_gate_records():
    yield
    with Session(engine) as session:
        skill_ids = session.exec(
            select(Skill.id).where(Skill.name.like("install-gate-%"))
        ).all()
        if skill_ids:
            session.exec(delete(Installation).where(Installation.skill_id.in_(skill_ids)))
            session.exec(delete(InstallationGroup).where(InstallationGroup.root_skill_id.in_(skill_ids)))
        session.exec(delete(Skill).where(Skill.name.like("install-gate-%")))
        session.exec(delete(Skill).where(Skill.name.like("tree-install-%")))
        session.commit()


def _patch_provider(monkeypatch, target: Path):
    monkeypatch.setattr(skills_router, "provider_paths", lambda *args: [target])


def test_allow_skill_installs_without_force(tmp_path: Path, monkeypatch):
    skill = _create_skill(tmp_path)
    target = tmp_path / "agent-skills"
    _patch_provider(monkeypatch, target)

    with TestClient(app) as client:
        response = client.post(
            f"/api/skills/{skill.id}/install",
            json={"provider": "claude-code"},
        )

    assert response.status_code == 200
    assert "force_override_reasons" not in response.json()
    assert response.json()["group_id"] is None
    assert (target / skill.name / "SKILL.md").exists()


def test_review_with_high_risk_level_does_not_require_force(tmp_path: Path, monkeypatch):
    skill = _create_skill(tmp_path, decision="review", risk_level="high")
    target = tmp_path / "agent-skills"
    _patch_provider(monkeypatch, target)

    with TestClient(app) as client:
        response = client.post(
            f"/api/skills/{skill.id}/install",
            json={"provider": "claude-code"},
        )

    assert response.status_code == 200
    assert "force_override_reasons" not in response.json()


def test_deny_requires_force_and_force_response_explains_override(tmp_path: Path, monkeypatch):
    skill = _create_skill(tmp_path, decision="deny", risk_level="high")
    target = tmp_path / "agent-skills"
    _patch_provider(monkeypatch, target)

    with TestClient(app) as client:
        blocked = client.post(
            f"/api/skills/{skill.id}/install",
            json={"provider": "claude-code"},
        )
        forced = client.post(
            f"/api/skills/{skill.id}/install",
            json={"provider": "claude-code", "force": True},
        )

    assert blocked.status_code == 409
    assert blocked.json()["detail"]["reasons"] == [
        {"code": "deny", "message": "审计最终决策为 deny，必须显式 force 才能装载"}
    ]
    assert forced.status_code == 200
    assert [item["code"] for item in forced.json()["force_override_reasons"]] == ["deny"]


def test_critical_requires_force_even_when_decision_allows(tmp_path: Path, monkeypatch):
    skill = _create_skill(tmp_path, risk_level="critical")
    _patch_provider(monkeypatch, tmp_path / "agent-skills")

    with TestClient(app) as client:
        blocked = client.post(
            f"/api/skills/{skill.id}/install",
            json={"provider": "claude-code"},
        )

    assert blocked.status_code == 409
    assert blocked.json()["detail"]["reasons"][0]["code"] == "critical"


def test_changed_disk_content_requires_reaudit(tmp_path: Path, monkeypatch):
    skill = _create_skill(tmp_path)
    Path(skill.local_path, "SKILL.md").write_text("# Changed after audit\n", encoding="utf-8")
    _patch_provider(monkeypatch, tmp_path / "agent-skills")

    with TestClient(app) as client:
        response = client.post(
            f"/api/skills/{skill.id}/install",
            json={"provider": "claude-code"},
        )
        forced = client.post(
            f"/api/skills/{skill.id}/install",
            json={"provider": "claude-code", "force": True},
        )

    assert response.status_code == 409
    assert response.json()["detail"]["reasons"][0]["code"] == "content_changed"
    assert forced.status_code == 200
    assert forced.json()["force_override_reasons"][0]["code"] == "content_changed"


def test_parent_gate_uses_aggregate_fingerprint_when_child_changes(tmp_path: Path):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "SKILL.md").write_text("# Parent\n", encoding="utf-8")
    child = root / "skills" / "child"
    child.mkdir(parents=True)
    (child / "SKILL.md").write_text("# Child\n", encoding="utf-8")
    fingerprint = compute_content_fingerprint(root)
    skill = Skill(
        name="tree-parent",
        local_path=str(root),
        import_group_id="group",
        legacy_flattened=False,
        content_hash=fingerprint["content_hash"],
        tree_content_hash=fingerprint["content_hash"],
        audit_json=json.dumps(_report(root)),
    )

    child.joinpath("SKILL.md").write_text("# Child changed\n", encoding="utf-8")

    reasons = skills_router._install_gate_reasons(skill)

    assert reasons[0]["code"] == "content_changed"


def _create_install_tree(tmp_path: Path) -> tuple[Skill, list[Skill]]:
    root = tmp_path / "tree"
    root.mkdir()
    (root / "SKILL.md").write_text("# Parent\n", encoding="utf-8")
    children = []
    for index in range(3):
        child_root = root / "skills" / f"child-{index}"
        child_root.mkdir(parents=True)
        (child_root / "SKILL.md").write_text(f"# Child {index}\n", encoding="utf-8")
        children.append(
            Skill(
                name=f"tree-install-child-{index}",
                local_path=str(child_root),
                import_group_id="tree-install-group",
                relative_path=f"skills/child-{index}",
                parent_skill_id=None,
                audit_json=json.dumps(_report(child_root)),
                content_hash=_report(child_root)["content_hash"],
                tree_content_hash=_report(child_root)["content_hash"],
            )
        )
    parent_report = _report(root)
    parent = Skill(
        name="tree-install-parent",
        local_path=str(root),
        import_group_id="tree-install-group",
        relative_path=".",
        audit_json=json.dumps(parent_report),
        content_hash=parent_report["content_hash"],
        tree_content_hash=parent_report["content_hash"],
    )
    with Session(engine) as session:
        session.add(parent)
        session.flush()
        for child in children:
            child.parent_skill_id = parent.id
            session.add(child)
        session.commit()
        session.refresh(parent)
        for child in children:
            session.refresh(child)
    return parent, children


def test_parent_install_lists_all_child_gate_reasons_and_force_installs_tree(
    tmp_path: Path, monkeypatch
):
    parent, children = _create_install_tree(tmp_path)
    unaudited = children[0]
    changed = children[1]
    denied = children[2]
    expected_names = {parent.name, unaudited.name, changed.name, denied.name}
    unaudited.audit_json = "{}"
    with Session(engine) as session:
        session.add(unaudited)
        session.commit()
    changed_report = json.loads(changed.audit_json)
    Path(changed.local_path, "SKILL.md").write_text("# Changed\n", encoding="utf-8")
    changed.audit_json = json.dumps(changed_report)
    with Session(engine) as session:
        session.add(changed)
        session.commit()
    denied_report = json.loads(denied.audit_json)
    denied_report["decision"] = "deny"
    denied.audit_json = json.dumps(denied_report)
    with Session(engine) as session:
        session.add(denied)
        session.commit()
    target = tmp_path / "agent-skills"
    _patch_provider(monkeypatch, target)

    with TestClient(app) as client:
        preview = client.get(f"/api/skills/{parent.id}").json()["installation_preview"]
        blocked = client.post(
            f"/api/skills/{parent.id}/install",
            json={"provider": "claude-code"},
        )
        forced = client.post(
            f"/api/skills/{parent.id}/install",
            json={"provider": "claude-code", "force": True},
        )

    assert preview["tree_size"] == 4
    assert {reason["skill_name"] for reason in preview["gate_reasons"]} == expected_names
    assert blocked.status_code == 409
    blocked_reasons = blocked.json()["detail"]["reasons"]
    assert {reason["skill_name"] for reason in blocked_reasons} == expected_names
    assert {reason["code"] for reason in blocked_reasons} == {
        "not_audited",
        "content_changed",
        "deny",
    }
    assert forced.status_code == 200
    assert len(forced.json()["force_override_reasons"]) == 4
    assert len(forced.json()["installed_skill_ids"]) == 4
    assert (target / parent.name / "skills" / "child-0" / "SKILL.md").exists()


def test_uninstall_parent_tree_removes_batch_and_all_records(tmp_path: Path, monkeypatch):
    parent, children = _create_install_tree(tmp_path)
    target = tmp_path / "agent-skills"
    _patch_provider(monkeypatch, target)

    with TestClient(app) as client:
        installed = client.post(
            f"/api/skills/{parent.id}/install",
            json={"provider": "claude-code"},
        )
        assert installed.status_code == 200
        child_install = client.get(f"/api/skills/{children[0].id}").json()["installations"][0]
        rejected = client.delete(
            f"/api/skills/{children[0].id}/install/{child_install['id']}"
        )
        removed = client.delete(
            f"/api/skills/{parent.id}/install/{installed.json()['id']}"
        )

    assert rejected.status_code == 409
    assert removed.status_code == 200
    assert not (target / parent.name).exists()
    with Session(engine) as session:
        assert not session.exec(
            select(Installation).where(Installation.group_id == installed.json()["group_id"])
        ).all()
        assert session.get(InstallationGroup, installed.json()["group_id"]) is None


def test_deleting_tree_skill_removes_all_group_nodes(tmp_path: Path, monkeypatch):
    parent, children = _create_install_tree(tmp_path)
    target = tmp_path / "agent-skills"
    _patch_provider(monkeypatch, target)

    with TestClient(app) as client:
        installed = client.post(
            f"/api/skills/{parent.id}/install",
            json={"provider": "claude-code"},
        )
        assert installed.status_code == 200
        deleted = client.delete(f"/api/skills/{parent.id}")
        assert deleted.status_code == 200
        assert client.get(f"/api/skills/{children[0].id}").status_code == 404

    assert not (target / parent.name).exists()
    with Session(engine) as session:
        assert not session.exec(
            select(Skill).where(Skill.import_group_id == "tree-install-group")
        ).all()


def test_deleting_legacy_and_single_skills_removes_installed_copies(
    tmp_path: Path, monkeypatch
):
    legacy = _create_skill(tmp_path / "legacy")
    single = _create_skill(tmp_path / "single")
    with Session(engine) as session:
        saved = session.get(Skill, legacy.id)
        saved.legacy_flattened = True
        session.add(saved)
        session.commit()
    legacy_target = tmp_path / "legacy-agent"
    single_target = tmp_path / "single-agent"

    def provider_paths(provider, scope, project_path=None):
        return [legacy_target if provider == "legacy" else single_target]

    monkeypatch.setattr(skills_router, "provider_paths", provider_paths)
    with TestClient(app) as client:
        assert client.post(
            f"/api/skills/{legacy.id}/install",
            json={"provider": "legacy"},
        ).status_code == 200
        assert client.post(
            f"/api/skills/{single.id}/install",
            json={"provider": "single"},
        ).status_code == 200
        assert (legacy_target / legacy.name).exists()
        assert (single_target / single.name).exists()
        legacy_deleted = client.delete(f"/api/skills/{legacy.id}")
        single_deleted = client.delete(f"/api/skills/{single.id}")

    assert legacy_deleted.status_code == 200
    assert single_deleted.status_code == 200
    assert legacy_deleted.json()["deleted_skills"] == [{"id": legacy.id, "name": legacy.name}]
    assert not (legacy_target / legacy.name).exists()
    assert not (single_target / single.name).exists()


def test_unaudited_and_deep_unavailable_skills_are_not_clean(tmp_path: Path, monkeypatch):
    unaudited = _create_skill(tmp_path / "unaudited", {})
    unavailable = _create_skill(tmp_path / "unavailable")
    with Session(engine) as session:
        saved = session.get(Skill, unavailable.id)
        report = json.loads(saved.audit_json)
        report["status"] = "deep_unavailable"
        saved.audit_json = json.dumps(report)
        session.add(saved)
        session.commit()
    _patch_provider(monkeypatch, tmp_path / "agent-skills")

    with TestClient(app) as client:
        unaudited_response = client.post(
            f"/api/skills/{unaudited.id}/install",
            json={"provider": "claude-code"},
        )
        unavailable_response = client.post(
            f"/api/skills/{unavailable.id}/install",
            json={"provider": "claude-code"},
        )

    assert unaudited_response.status_code == 409
    assert unaudited_response.json()["detail"]["reasons"][0]["code"] == "not_audited"
    assert unavailable_response.status_code == 409
    assert unavailable_response.json()["detail"]["reasons"][0]["code"] == "deep_unavailable"


def test_generate_records_full_fingerprint_and_gate_detects_rug_pull(tmp_path: Path, monkeypatch):
    library = tmp_path / "library"

    async def fake_generate_json(prompt, settings):
        return {
            "name": "generated-install-gate",
            "description": "generated test skill",
            "content": "# Generated\n",
        }

    monkeypatch.setattr(skills_router, "ensure_library", lambda: library)
    monkeypatch.setattr(skills_router, "generate_json", fake_generate_json)
    target = tmp_path / "agent-skills"
    _patch_provider(monkeypatch, target)

    with TestClient(app) as client:
        generated = client.post("/api/skills/generate", json={"description": "test"})
        skill_id = generated.json()["id"]
        detail = client.get(f"/api/skills/{skill_id}").json()
        Path(detail["local_path"], "SKILL.md").write_text("# Generated but changed\n", encoding="utf-8")
        install = client.post(
            f"/api/skills/{skill_id}/install",
            json={"provider": "claude-code"},
        )

    report = detail["audit"]
    assert generated.status_code == 200
    assert report["content_fingerprint"]["skill_md"]
    assert report["content_fingerprint"]["tree"]
    assert report["content_fingerprint"]["files"]["SKILL.md"]
    assert install.status_code == 409
    assert install.json()["detail"]["reasons"][0]["code"] == "content_changed"
