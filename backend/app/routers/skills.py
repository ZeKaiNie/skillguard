"""技能库、导入、审计、安装和生成 API。"""
import json
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlmodel import Session, select
from starlette.concurrency import run_in_threadpool

from ..core.config import ensure_library, load_settings
from ..core.db import get_session
from ..models.db import Installation, Skill
from ..services.audit_service import audit_directory
from ..services.content_fingerprint import (
    audit_cache_matches,
    changed_files,
    compute_content_fingerprint,
)
from ..services.deep_audit_service import deep_audit_directory
from ..services.importer import import_github, import_local
from ..services.llm import audit_skill_with_llm, generate_json
from ..services.providers import provider_paths

router = APIRouter(prefix="/api/skills", tags=["skills"])


class GithubImport(BaseModel):
    url: str


class LocalImport(BaseModel):
    path: str


class AuditRequest(BaseModel):
    use_llm: bool = False
    mode: str = "quick"
    allow_unsafe_subprocess: bool = False
    force: bool = False


class InstallRequest(BaseModel):
    provider: str
    scope: str = "user"
    project_path: str | None = None
    force: bool = False


class GenerateRequest(BaseModel):
    description: str | None = None
    conversation: str | None = None


class PublishRequest(BaseModel):
    repo_url: str
    subdir: str | None = None


def _install_gate_reasons(skill: Skill) -> list[dict[str, str]]:
    """返回安装前必须显式确认的原因。"""
    try:
        report = json.loads(skill.audit_json or "{}")
    except json.JSONDecodeError:
        report = {}
    reasons: list[dict[str, str]] = []

    if not isinstance(report, dict) or not report.get("decision"):
        reasons.append(
            {
                "code": "not_audited",
                "message": "技能尚未完成审计，请先执行审计后再装载",
            }
        )
        return reasons

    if report.get("status") == "deep_unavailable":
        reasons.append(
            {
                "code": "deep_unavailable",
                "message": "深度审计未完成（Docker 不可用），不能按干净审计结果放行",
            }
        )

    try:
        current = compute_content_fingerprint(Path(skill.local_path))
    except OSError:
        current = None
    recorded = report.get("content_fingerprint")
    if not current or not isinstance(recorded, dict):
        reasons.append(
            {
                "code": "fingerprint_missing",
                "message": "审计报告没有完整内容指纹，请先重新审计",
            }
        )
    elif (
        recorded.get("skill_md") != current["skill_md_hash"]
        or recorded.get("files") != current["file_hashes"]
        or recorded.get("tree") != current["tree_hash"]
        or report.get("content_hash") != current["content_hash"]
    ):
        reasons.append(
            {
                "code": "content_changed",
                "message": "磁盘内容与审计报告指纹不一致，可能发生 rug-pull，请先重新审计",
            }
        )

    if report.get("decision") == "deny":
        reasons.append(
            {
                "code": "deny",
                "message": "审计最终决策为 deny，必须显式 force 才能装载",
            }
        )
    if report.get("risk_level") == "critical":
        reasons.append(
            {
                "code": "critical",
                "message": "技能风险等级为 critical，必须显式 force 才能装载",
            }
        )
    return reasons


def _persist_imported(items: list[dict], session: Session) -> list[Skill]:
    saved = []
    for item in items:
        audit = item["audit"]
        source_url = item.get("source_url", "")
        existing = session.exec(
            select(Skill).where(Skill.name == item["name"], Skill.source_url == source_url)
        ).first()
        previous_files = existing.file_hashes_json if existing else "{}"
        content_changed_flag = bool(existing and existing.content_hash != item["content_hash"])
        if content_changed_flag:
            changed = changed_files(previous_files, {"file_hashes": item.get("file_hashes", {})})
            audit["content_changed"] = True
            audit["changed_files"] = changed
        else:
            audit.setdefault("content_changed", False)
            audit.setdefault("changed_files", [])
        if existing:
            existing.description = audit.get("description", item.get("description", ""))
            existing.commit_sha = item.get("commit_sha", "")
            existing.content_hash = item["content_hash"]
            existing.skill_md_hash = item.get("skill_md_hash", "")
            existing.file_hashes_json = json.dumps(item.get("file_hashes", {}), ensure_ascii=False)
            existing.content_changed = content_changed_flag
            existing.local_path = item["local_path"]
            existing.risk_level = audit.get("risk_level", "unknown")
            existing.audit_json = json.dumps(audit, ensure_ascii=False)
            existing.updated_at = datetime.now(timezone.utc)
            obj = existing
        else:
            obj = Skill(
                name=item["name"],
                description=audit.get("description", item.get("description", "")),
                source_url=source_url,
                commit_sha=item.get("commit_sha", ""),
                content_hash=item["content_hash"],
                skill_md_hash=item.get("skill_md_hash", ""),
                file_hashes_json=json.dumps(item.get("file_hashes", {}), ensure_ascii=False),
                content_changed=False,
                local_path=item["local_path"],
                risk_level=audit.get("risk_level", "unknown"),
                audit_json=json.dumps(audit, ensure_ascii=False),
            )
        session.add(obj)
        saved.append(obj)
    session.commit()
    for obj in saved:
        session.refresh(obj)
    return saved


@router.get("")
def list_skills(session: Session = Depends(get_session)):
    skills = session.exec(select(Skill).order_by(Skill.id.desc())).all()
    return [
        {
            "id": skill.id,
            "name": skill.name,
            "description": skill.description,
            "source_url": skill.source_url,
            "commit_sha": skill.commit_sha,
            "content_hash": skill.content_hash,
            "skill_md_hash": skill.skill_md_hash,
            "content_changed": skill.content_changed,
            "local_path": skill.local_path,
            "risk_level": skill.risk_level,
            "status": skill.status,
            "created_at": skill.created_at,
            "updated_at": skill.updated_at,
            "decision": json.loads(skill.audit_json or "{}").get("decision"),
            "honeypot_triggered": json.loads(skill.audit_json or "{}")
            .get("dynamic", {})
            .get("honeypot_triggered", False),
            "installations": [
                item.model_dump()
                for item in session.exec(
                    select(Installation).where(Installation.skill_id == skill.id)
                ).all()
            ],
        }
        for skill in skills
    ]


@router.get("/{skill_id}")
def get_skill(skill_id: int, session: Session = Depends(get_session)):
    skill = session.get(Skill, skill_id)
    if not skill:
        raise HTTPException(404, "技能不存在")
    installations = session.exec(
        select(Installation).where(Installation.skill_id == skill_id)
    ).all()
    return {
        **skill.model_dump(),
        "installations": [item.model_dump() for item in installations],
        "audit": json.loads(skill.audit_json or "{}"),
    }


@router.post("/import/github")
def import_from_github(body: GithubImport, session: Session = Depends(get_session)):
    try:
        return _persist_imported(import_github(body.url), session)
    except Exception as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/import/local")
def import_from_local(body: LocalImport, session: Session = Depends(get_session)):
    try:
        return _persist_imported(import_local(body.path), session)
    except Exception as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/{skill_id}/audit")
async def audit_skill(skill_id: int, body: AuditRequest | None = None, session: Session = Depends(get_session)):
    skill = session.get(Skill, skill_id)
    if not skill:
        raise HTTPException(404, "技能不存在")
    request = body or AuditRequest()
    if request.mode not in {"quick", "deep"}:
        raise HTTPException(400, "mode 必须是 quick 或 deep")
    fingerprint = compute_content_fingerprint(Path(skill.local_path))
    content_changed = bool(skill.content_hash and skill.content_hash != fingerprint["content_hash"])
    current_changed_files = (
        changed_files(skill.file_hashes_json, fingerprint) if content_changed else []
    )
    cached = json.loads(skill.audit_json or "{}")
    cache_matches = audit_cache_matches(
        cached,
        fingerprint,
        mode=request.mode,
        use_llm=request.use_llm,
        force=request.force,
    )
    if cache_matches:
        return {**cached, "cache_hit": True}
    if request.mode == "deep":
        report = await run_in_threadpool(
            deep_audit_directory,
            Path(skill.local_path),
            request.allow_unsafe_subprocess,
        )
    else:
        report = audit_directory(Path(skill.local_path))
    if request.use_llm:
        try:
            await audit_skill_with_llm(Path(skill.local_path), report)
            if request.mode == "quick":
                report["status"] = "complete"
        except Exception as exc:
            report["llm_error"] = str(exc)
    report["content_hash"] = fingerprint["content_hash"]
    report["skill_md_hash"] = fingerprint["skill_md_hash"]
    report["file_hashes"] = fingerprint["file_hashes"]
    report["content_fingerprint"] = {
        "skill_md": fingerprint["skill_md_hash"],
        "files": fingerprint["file_hashes"],
        "tree": fingerprint["tree_hash"],
    }
    report["mode"] = request.mode
    report["llm_enabled"] = request.use_llm
    report["cache_hit"] = False
    report["content_changed"] = content_changed or skill.content_changed
    report["changed_files"] = current_changed_files or cached.get("changed_files", [])
    skill.content_hash = fingerprint["content_hash"]
    skill.skill_md_hash = fingerprint["skill_md_hash"]
    skill.file_hashes_json = json.dumps(fingerprint["file_hashes"], ensure_ascii=False)
    skill.content_changed = content_changed or skill.content_changed
    skill.audit_json = json.dumps(report, ensure_ascii=False)
    skill.risk_level = report["risk_level"]
    skill.updated_at = datetime.now(timezone.utc)
    session.add(skill)
    session.commit()
    return report


@router.get("/{skill_id}/audit")
def get_audit(skill_id: int, session: Session = Depends(get_session)):
    skill = session.get(Skill, skill_id)
    if not skill:
        raise HTTPException(404, "技能不存在")
    return json.loads(skill.audit_json or "{}")


@router.post("/{skill_id}/install")
def install_skill(skill_id: int, body: InstallRequest, session: Session = Depends(get_session)):
    skill = session.get(Skill, skill_id)
    if not skill:
        raise HTTPException(404, "技能不存在")
    gate_reasons = _install_gate_reasons(skill)
    if gate_reasons and not body.force:
        raise HTTPException(
            409,
            {
                "code": "install_gate",
                "force_required": True,
                "reasons": gate_reasons,
            },
        )
    try:
        target_root = provider_paths(body.provider, body.scope, body.project_path)[0]
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    target = target_root / skill.name
    target_root.mkdir(parents=True, exist_ok=True)
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(skill.local_path, target)
    installation = Installation(skill_id=skill.id, provider=body.provider, scope=body.scope, path=str(target))
    session.add(installation)
    session.commit()
    session.refresh(installation)
    result = installation.model_dump()
    if gate_reasons:
        result["force_override_reasons"] = gate_reasons
    return result


@router.delete("/{skill_id}/install/{installation_id}")
def uninstall_skill(skill_id: int, installation_id: int, session: Session = Depends(get_session)):
    installation = session.get(Installation, installation_id)
    if not installation or installation.skill_id != skill_id:
        raise HTTPException(404, "装载记录不存在")
    path = Path(installation.path)
    if path.exists():
        shutil.rmtree(path)
    session.delete(installation)
    session.commit()
    return {"ok": True}


@router.delete("/{skill_id}")
def delete_skill(skill_id: int, session: Session = Depends(get_session)):
    skill = session.get(Skill, skill_id)
    if not skill:
        raise HTTPException(404, "技能不存在")
    installations = session.exec(
        select(Installation).where(Installation.skill_id == skill_id)
    ).all()
    for installation in installations:
        path = Path(installation.path)
        if path.exists():
            shutil.rmtree(path)
        session.delete(installation)
    local_path = Path(skill.local_path)
    if local_path.exists():
        shutil.rmtree(local_path)
    session.delete(skill)
    session.commit()
    return {"ok": True}


@router.post("/generate")
async def generate_skill(body: GenerateRequest, session: Session = Depends(get_session)):
    text = body.description or body.conversation
    if not text:
        raise HTTPException(400, "description 或 conversation 至少提供一个")
    prompt = """生成一个 Agent Skills 标准的 SKILL.md 草稿，只输出 JSON：
{"name":"kebab-case","description":"做什么以及何时使用","content":"完整 Markdown"}
要求 name 与目录名兼容，不写入秘密，不使用过宽权限。输入：""" + text
    try:
        draft = await generate_json(prompt, load_settings())
    except Exception as exc:
        raise HTTPException(502, str(exc)) from exc
    name = draft.get("name", "generated-skill")
    target = ensure_library() / name
    target.mkdir(parents=True, exist_ok=True)
    (target / "SKILL.md").write_text(draft["content"], encoding="utf-8")
    report = audit_directory(target)
    fingerprint = compute_content_fingerprint(target)
    report.update(
        {
            "content_hash": fingerprint["content_hash"],
            "skill_md_hash": fingerprint["skill_md_hash"],
            "file_hashes": fingerprint["file_hashes"],
            "content_fingerprint": {
                "skill_md": fingerprint["skill_md_hash"],
                "files": fingerprint["file_hashes"],
                "tree": fingerprint["tree_hash"],
            },
            "mode": "quick",
            "llm_enabled": False,
        }
    )
    obj = Skill(name=name, description=draft.get("description", ""), local_path=str(target),
                content_hash=fingerprint["content_hash"],
                skill_md_hash=fingerprint["skill_md_hash"],
                file_hashes_json=json.dumps(fingerprint["file_hashes"], ensure_ascii=False),
                risk_level=report["risk_level"], status="draft", audit_json=json.dumps(report, ensure_ascii=False))
    session.add(obj)
    session.commit()
    session.refresh(obj)
    return obj


@router.post("/{skill_id}/approve")
def approve_skill(skill_id: int, session: Session = Depends(get_session)):
    skill = session.get(Skill, skill_id)
    if not skill:
        raise HTTPException(404, "技能不存在")
    skill.status = "approved"
    session.add(skill)
    session.commit()
    return skill


@router.post("/{skill_id}/publish")
def publish_skill(skill_id: int, body: PublishRequest, session: Session = Depends(get_session)):
    """把技能复制到已认证的 Git 仓库并提交推送。"""
    skill = session.get(Skill, skill_id)
    if not skill:
        raise HTTPException(404, "技能不存在")
    try:
        with tempfile.TemporaryDirectory(prefix="skillguard-publish-") as temp:
            root = Path(temp) / "repo"
            subprocess.run(["git", "clone", body.repo_url, str(root)], check=True, capture_output=True, text=True)
            target = root / (body.subdir or skill.name)
            if target.exists():
                shutil.rmtree(target)
            shutil.copytree(skill.local_path, target)
            readme = root / "README.md"
            old = readme.read_text(encoding="utf-8") if readme.exists() else "# Skills\n\n"
            if "| Name | Description | Risk |" not in old:
                old += "\n| Name | Description | Risk |\n|---|---|---|\n"
            if f"| {skill.name} |" not in old:
                old += f"| {skill.name} | {skill.description} | `{skill.risk_level}` |\n"
            readme.write_text(old, encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", str(target.relative_to(root)), "README.md"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", f"Add skill {skill.name}"], check=True, capture_output=True, text=True)
            subprocess.run(["git", "-C", str(root), "push"], check=True, capture_output=True, text=True)
        return {"ok": True, "repo_url": body.repo_url, "skill": skill.name}
    except subprocess.CalledProcessError as exc:
        raise HTTPException(400, exc.stderr or "git publish failed") from exc
