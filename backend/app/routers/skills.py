"""技能库、导入、审计、安装和生成 API。"""
import json
import logging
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
from ..models.db import FindingBaseline, Installation, InstallationGroup, Skill
from ..services.audit_service import audit_directory
from ..services.baseline_service import (
    annotate_findings,
    apply_baselines,
    content_fingerprint_matches,
    is_unsuppressible,
)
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
logger = logging.getLogger(__name__)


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


class BaselineRequest(BaseModel):
    finding_fingerprint: str


def _report_with_baselines(
    skill: Skill,
    report: dict,
    session: Session,
    fingerprint: dict | None = None,
) -> dict:
    current = fingerprint or compute_content_fingerprint(Path(skill.local_path))
    return apply_baselines(
        report,
        session.exec(select(FindingBaseline).where(FindingBaseline.skill_id == skill.id)).all(),
        current_content_hash=current["content_hash"],
    )


def _nested_skill_dirs(root: Path) -> set[Path]:
    """返回 root 下嵌套技能目录，避免父节点重复审计子节点内容。"""
    return {
        path.parent
        for path in root.rglob("SKILL.md")
        if path.parent != root
    }


def _audit_exclude_dirs(skill: Skill) -> set[Path]:
    if skill.legacy_flattened or not skill.import_group_id:
        return set()
    return _nested_skill_dirs(Path(skill.local_path))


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


def _skill_installation_tree(skill: Skill, session: Session) -> list[Skill]:
    """返回以 skill 为根的导入树；legacy 记录保持单节点语义。"""
    if skill.legacy_flattened or not skill.import_group_id:
        return [skill]
    by_parent: dict[int | None, list[Skill]] = {}
    group_skills = session.exec(
        select(Skill).where(Skill.import_group_id == skill.import_group_id)
    ).all()
    for item in group_skills:
        by_parent.setdefault(item.parent_skill_id, []).append(item)
    result: list[Skill] = []
    pending = [skill]
    while pending:
        current = pending.pop(0)
        result.append(current)
        pending[0:0] = sorted(
            by_parent.get(current.id, []),
            key=lambda item: (item.depth, item.relative_path, item.id or 0),
        )
    return result


def _tree_install_gate_reasons(
    skill: Skill, session: Session
) -> tuple[list[Skill], list[dict[str, str]]]:
    nodes = _skill_installation_tree(skill, session)
    if skill.legacy_flattened or not skill.import_group_id:
        return nodes, _install_gate_reasons(skill)
    reasons: list[dict[str, str]] = []
    for node in nodes:
        for reason in _install_gate_reasons(node):
            reasons.append(
                {
                    **reason,
                    "skill_id": str(node.id),
                    "skill_name": node.name,
                    "message": f"{node.name}：{reason['message']}",
                }
            )
    return nodes, reasons


def _installation_preview(skill: Skill, session: Session) -> dict:
    if skill.legacy_flattened or not skill.import_group_id:
        return {
            "tree_size": 1,
            "shared_parent_files": [],
            "gate_reasons": _install_gate_reasons(skill),
        }
    nodes = session.exec(
        select(Skill).where(Skill.import_group_id == skill.import_group_id)
    ).all()
    root = next((item for item in nodes if item.parent_skill_id is None), skill)
    shared_parent_files: list[str] = []
    if skill.id != root.id:
        current = Path(skill.local_path).parent
        root_path = Path(root.local_path)
        while current == root_path or root_path in current.parents:
            shared_parent_files.extend(
                str(path.relative_to(root_path))
                for path in current.iterdir()
                if path.is_file() and path.name != "SKILL.md"
            )
            current = current.parent
    return {
        "tree_size": len(nodes),
        "is_tree_root": skill.id == root.id,
        "shared_parent_files": sorted(set(shared_parent_files)),
        "gate_reasons": _tree_install_gate_reasons(skill, session)[1],
    }


def _persist_imported(items: list[dict], session: Session) -> list[Skill]:
    saved = []
    item_objects: list[tuple[dict, Skill]] = []
    for item in items:
        audit = item["audit"]
        source_url = item.get("source_url", "")
        import_group_id = item.get("import_group_id", "")
        relative_path = item.get("relative_path", "")
        query = select(Skill).where(
            Skill.name == item["name"],
            Skill.source_url == source_url,
            Skill.relative_path == relative_path,
        )
        if import_group_id:
            query = query.where(Skill.import_group_id == import_group_id)
        else:
            query = query.where(Skill.import_group_id == "")
        existing = session.exec(query).first()
        previous_files = (
            existing.tree_file_hashes_json or existing.file_hashes_json
            if existing
            else "{}"
        )
        previous_hash = (
            existing.tree_content_hash or existing.content_hash if existing else ""
        )
        content_changed_flag = bool(existing and previous_hash != item["content_hash"])
        if content_changed_flag:
            changed = changed_files(previous_files, {"file_hashes": item.get("file_hashes", {})})
            audit["content_changed"] = True
            audit["changed_files"] = changed
        else:
            audit.setdefault("content_changed", False)
            audit.setdefault("changed_files", [])
        audit["raw_findings"] = annotate_findings(audit)
        audit["findings"] = audit["raw_findings"]
        if existing:
            existing.description = audit.get("description", item.get("description", ""))
            existing.commit_sha = item.get("commit_sha", "")
            existing.content_hash = item["content_hash"]
            existing.skill_md_hash = item.get("skill_md_hash", "")
            existing.file_hashes_json = json.dumps(item.get("file_hashes", {}), ensure_ascii=False)
            existing.parent_skill_id = None
            existing.import_group_id = import_group_id
            existing.relative_path = relative_path
            existing.depth = item.get("depth", 0)
            existing.legacy_flattened = item.get("legacy_flattened", existing.legacy_flattened)
            existing.node_content_hash = item.get("node_content_hash", "")
            existing.node_skill_md_hash = item.get("node_skill_md_hash", "")
            existing.node_file_hashes_json = json.dumps(
                item.get("node_file_hashes", {}), ensure_ascii=False
            )
            existing.tree_content_hash = item.get("tree_content_hash", item["content_hash"])
            existing.tree_file_hashes_json = json.dumps(
                item.get("tree_file_hashes", item.get("file_hashes", {})),
                ensure_ascii=False,
            )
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
                parent_skill_id=None,
                import_group_id=import_group_id,
                relative_path=relative_path,
                depth=item.get("depth", 0),
                legacy_flattened=item.get("legacy_flattened", not bool(import_group_id)),
                node_content_hash=item.get("node_content_hash", ""),
                node_skill_md_hash=item.get("node_skill_md_hash", ""),
                node_file_hashes_json=json.dumps(
                    item.get("node_file_hashes", {}), ensure_ascii=False
                ),
                tree_content_hash=item.get("tree_content_hash", item["content_hash"]),
                tree_file_hashes_json=json.dumps(
                    item.get("tree_file_hashes", item.get("file_hashes", {})),
                    ensure_ascii=False,
                ),
            )
        session.add(obj)
        saved.append(obj)
        item_objects.append((item, obj))
    session.flush()
    object_by_path = {
        (item.get("import_group_id", ""), item.get("relative_path", "")): obj
        for item, obj in item_objects
    }
    for item, obj in item_objects:
        parent_path = item.get("parent_relative_path")
        obj.parent_skill_id = (
            object_by_path[(item.get("import_group_id", ""), parent_path)].id
            if parent_path is not None
            else None
        )
        session.add(obj)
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
            "parent_skill_id": skill.parent_skill_id,
            "import_group_id": skill.import_group_id,
            "relative_path": skill.relative_path,
            "depth": skill.depth,
            "legacy_flattened": skill.legacy_flattened,
            "name": skill.name,
            "description": skill.description,
            "source_url": skill.source_url,
            "commit_sha": skill.commit_sha,
            "content_hash": skill.content_hash,
            "skill_md_hash": skill.skill_md_hash,
            "content_changed": skill.content_changed,
            "node_content_hash": skill.node_content_hash,
            "tree_content_hash": skill.tree_content_hash,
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
    report = json.loads(skill.audit_json or "{}")
    try:
        report = _report_with_baselines(skill, report, session)
    except OSError:
        pass
    return {
        **skill.model_dump(),
        "installations": [item.model_dump() for item in installations],
        "installation_preview": _installation_preview(skill, session),
        "audit": report,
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
    exclude_dirs = _audit_exclude_dirs(skill)
    node_fingerprint = compute_content_fingerprint(
        Path(skill.local_path), exclude_dirs=exclude_dirs
    )
    content_changed = bool(skill.content_hash and skill.content_hash != fingerprint["content_hash"])
    current_changed_files = (
        changed_files(
            skill.tree_file_hashes_json or skill.file_hashes_json,
            fingerprint,
        )
        if content_changed
        else []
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
        cached["cache_hit"] = True
        report = _report_with_baselines(skill, cached, session, fingerprint)
        skill.audit_json = json.dumps(report, ensure_ascii=False)
        session.add(skill)
        session.commit()
        return report
    if request.mode == "deep":
        report = await run_in_threadpool(
            deep_audit_directory,
            Path(skill.local_path),
            request.allow_unsafe_subprocess,
            exclude_dirs,
        )
    else:
        if exclude_dirs:
            report = audit_directory(Path(skill.local_path), exclude_dirs=exclude_dirs)
        else:
            report = audit_directory(Path(skill.local_path))
    if request.use_llm:
        try:
            await audit_skill_with_llm(Path(skill.local_path), report)
            if request.mode == "quick":
                report["status"] = "complete"
        except Exception as exc:
            report["llm_error"] = str(exc)
            logger.exception("LLM 审计失败: skill_id=%s", skill_id)
    report["content_hash"] = fingerprint["content_hash"]
    report["skill_md_hash"] = fingerprint["skill_md_hash"]
    report["file_hashes"] = fingerprint["file_hashes"]
    report["content_fingerprint"] = {
        "skill_md": fingerprint["skill_md_hash"],
        "files": fingerprint["file_hashes"],
        "tree": fingerprint["tree_hash"],
    }
    report["node_content_fingerprint"] = {
        "skill_md": node_fingerprint["skill_md_hash"],
        "files": node_fingerprint["file_hashes"],
        "tree": node_fingerprint["tree_hash"],
    }
    report["tree_content_fingerprint"] = report["content_fingerprint"]
    report["mode"] = request.mode
    report["llm_enabled"] = request.use_llm
    report["cache_hit"] = False
    report["content_changed"] = content_changed or skill.content_changed
    report["changed_files"] = current_changed_files or cached.get("changed_files", [])
    report = _report_with_baselines(skill, report, session, fingerprint)
    skill.content_hash = fingerprint["content_hash"]
    skill.skill_md_hash = fingerprint["skill_md_hash"]
    skill.file_hashes_json = json.dumps(fingerprint["file_hashes"], ensure_ascii=False)
    skill.node_content_hash = node_fingerprint["content_hash"]
    skill.node_skill_md_hash = node_fingerprint["skill_md_hash"]
    skill.node_file_hashes_json = json.dumps(
        node_fingerprint["file_hashes"], ensure_ascii=False
    )
    skill.tree_content_hash = fingerprint["content_hash"]
    skill.tree_file_hashes_json = json.dumps(
        fingerprint["file_hashes"], ensure_ascii=False
    )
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
    report = json.loads(skill.audit_json or "{}")
    if not report:
        return report
    try:
        fingerprint = compute_content_fingerprint(Path(skill.local_path))
    except OSError:
        fingerprint = None
    if fingerprint:
        report = _report_with_baselines(skill, report, session, fingerprint)
    return report


@router.post("/{skill_id}/baselines")
def approve_finding_baseline(
    skill_id: int,
    body: BaselineRequest,
    session: Session = Depends(get_session),
):
    skill = session.get(Skill, skill_id)
    if not skill:
        raise HTTPException(404, "技能不存在")
    try:
        current = compute_content_fingerprint(Path(skill.local_path))
    except OSError as exc:
        raise HTTPException(
            409,
            {
                "code": "content_unavailable",
                "message": "无法读取技能当前内容，不能批准告警",
            },
        ) from exc
    try:
        report = json.loads(skill.audit_json or "{}")
    except json.JSONDecodeError:
        report = {}
    if not isinstance(report, dict) or not content_fingerprint_matches(report, current):
        raise HTTPException(
            409,
            {
                "code": "content_changed",
                "message": "技能内容已变化，必须先重新审计后才能批准告警",
            },
        )
    findings = annotate_findings(report)
    finding = next(
        (
            item
            for item in findings
            if item.get("finding_fingerprint") == body.finding_fingerprint
        ),
        None,
    )
    if finding is None:
        raise HTTPException(
            404,
            {
                "code": "finding_not_found",
                "message": "当前审计报告中不存在这条告警，不能批准",
            },
        )
    unsuppressible, reason = is_unsuppressible(finding, report)
    if unsuppressible:
        raise HTTPException(
            409,
            {
                "code": "baseline_forbidden",
                "reason": "unsuppressible",
                "message": reason,
            },
        )
    existing = session.exec(
        select(FindingBaseline).where(
            FindingBaseline.skill_id == skill_id,
            FindingBaseline.finding_fingerprint == body.finding_fingerprint,
            FindingBaseline.content_hash == current["content_hash"],
            FindingBaseline.revoked_at.is_(None),
        )
    ).first()
    if existing:
        result = existing.model_dump()
        result["active"] = True
        return result
    baseline = FindingBaseline(
        skill_id=skill_id,
        finding_fingerprint=body.finding_fingerprint,
        content_hash=current["content_hash"],
        content_fingerprint_json=json.dumps(
            {
                "skill_md": current["skill_md_hash"],
                "files": current["file_hashes"],
                "tree": current["tree_hash"],
            },
            ensure_ascii=False,
        ),
        category=str(finding.get("category", "")),
        severity=str(finding.get("severity", "")),
        message=str(finding.get("message", "")),
        file_path=str(finding.get("file_path") or finding.get("file") or ""),
        evidence=str(finding.get("evidence", "")),
    )
    session.add(baseline)
    session.commit()
    session.refresh(baseline)
    result = baseline.model_dump()
    result["active"] = True
    return result


@router.get("/{skill_id}/baselines")
def list_finding_baselines(skill_id: int, session: Session = Depends(get_session)):
    skill = session.get(Skill, skill_id)
    if not skill:
        raise HTTPException(404, "技能不存在")
    try:
        report = json.loads(skill.audit_json or "{}")
    except json.JSONDecodeError:
        report = {}
    try:
        current = compute_content_fingerprint(Path(skill.local_path))
    except OSError:
        current = None
    current_hash = current["content_hash"] if current else ""
    items = []
    for baseline in session.exec(
        select(FindingBaseline)
        .where(FindingBaseline.skill_id == skill_id)
        .order_by(FindingBaseline.approved_at.desc())
    ).all():
        current_content = bool(current_hash and baseline.content_hash == current_hash)
        report_content = bool(
            isinstance(report, dict)
            and current
            and content_fingerprint_matches(report, current)
        )
        result = baseline.model_dump()
        result["active"] = (
            baseline.revoked_at is None
            and current_content
            and report_content
        )
        result["content_status"] = (
            "revoked"
            if baseline.revoked_at is not None
            else "current"
            if result["active"]
            else "expired"
        )
        items.append(result)
    return items


@router.delete("/{skill_id}/baselines/{baseline_id}")
def revoke_finding_baseline(
    skill_id: int,
    baseline_id: int,
    session: Session = Depends(get_session),
):
    baseline = session.get(FindingBaseline, baseline_id)
    if not baseline or baseline.skill_id != skill_id:
        raise HTTPException(404, "告警批准记录不存在")
    if baseline.revoked_at is None:
        baseline.revoked_at = datetime.now(timezone.utc)
        session.add(baseline)
        session.commit()
        session.refresh(baseline)
    result = baseline.model_dump()
    result["active"] = False
    return result


@router.post("/{skill_id}/install")
def install_skill(skill_id: int, body: InstallRequest, session: Session = Depends(get_session)):
    skill = session.get(Skill, skill_id)
    if not skill:
        raise HTTPException(404, "技能不存在")
    nodes, gate_reasons = _tree_install_gate_reasons(skill, session)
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
    group = None
    if len(nodes) > 1 or (not skill.legacy_flattened and skill.import_group_id):
        group = InstallationGroup(
            root_skill_id=skill.id,
            provider=body.provider,
            scope=body.scope,
            target_root=str(target),
        )
        session.add(group)
        session.flush()
    installations = []
    selected_relative = Path(skill.relative_path or ".")
    for node in nodes:
        node_relative = Path(node.relative_path or ".")
        relative = (
            node_relative.relative_to(selected_relative)
            if selected_relative != Path(".")
            else node_relative
        )
        relative_text = relative.as_posix()
        node_target = target / relative_text if relative_text != "." else target
        installations.append(
            Installation(
                skill_id=node.id,
                group_id=group.id if group else None,
                inherited=bool(group and node.id != skill.id),
                provider=body.provider,
                scope=body.scope,
                path=str(node_target),
            )
        )
    session.add_all(installations)
    session.commit()
    for installation in installations:
        session.refresh(installation)
    installation = next(item for item in installations if item.skill_id == skill.id)
    result = installation.model_dump()
    result["group_installation"] = bool(group)
    result["installed_skill_ids"] = [node.id for node in nodes]
    if gate_reasons:
        result["force_override_reasons"] = gate_reasons
    return result


@router.delete("/{skill_id}/install/{installation_id}")
def uninstall_skill(skill_id: int, installation_id: int, session: Session = Depends(get_session)):
    installation = session.get(Installation, installation_id)
    if not installation or installation.skill_id != skill_id:
        raise HTTPException(404, "装载记录不存在")
    if installation.group_id:
        group = session.get(InstallationGroup, installation.group_id)
        if not group:
            raise HTTPException(409, "装载批次记录缺失，无法安全卸载")
        if installation.inherited:
            raise HTTPException(
                409,
                {
                    "code": "tree_installation",
                    "message": "该子技能属于父技能安装批次，第一版不支持单独摘除，请卸载整棵技能树",
                },
            )
        path = Path(group.target_root)
        if path.exists():
            shutil.rmtree(path)
        group_installations = session.exec(
            select(Installation).where(Installation.group_id == group.id)
        ).all()
        for item in group_installations:
            session.delete(item)
        session.delete(group)
        session.commit()
        return {"ok": True, "removed_skill_ids": [item.skill_id for item in group_installations]}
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
    tree_skills = (
        session.exec(select(Skill).where(Skill.import_group_id == skill.import_group_id)).all()
        if skill.import_group_id and not skill.legacy_flattened
        else [skill]
    )
    tree_ids = [item.id for item in tree_skills]
    group_ids = {
        item.group_id
        for item in session.exec(
            select(Installation).where(Installation.skill_id.in_(tree_ids))
        ).all()
        if item.group_id
    }
    installations = session.exec(
        select(Installation).where(Installation.skill_id.in_(tree_ids))
    ).all()
    baselines = session.exec(
        select(FindingBaseline).where(FindingBaseline.skill_id.in_(tree_ids))
    ).all()
    for installation in installations:
        if not installation.group_id:
            path = Path(installation.path)
            if path.exists():
                shutil.rmtree(path)
        session.delete(installation)
    for group_id in group_ids:
        group = session.get(InstallationGroup, group_id)
        if group:
            path = Path(group.target_root)
            if path.exists():
                shutil.rmtree(path)
            session.delete(group)
    for baseline in baselines:
        session.delete(baseline)
    local_paths = {
        Path(item.local_path)
        for item in tree_skills
        if item.parent_skill_id is None
    }
    if not local_paths:
        local_paths = {Path(skill.local_path)}
    for local_path in local_paths:
        if local_path.exists():
            shutil.rmtree(local_path)
    for item in tree_skills:
        session.delete(item)
    session.commit()
    deleted_skills = [{"id": item.id, "name": item.name} for item in tree_skills]
    return {
        "ok": True,
        "deleted_skill_ids": [item["id"] for item in deleted_skills],
        "deleted_skills": deleted_skills,
    }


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
    report["raw_findings"] = annotate_findings(report)
    report["findings"] = report["raw_findings"]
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
