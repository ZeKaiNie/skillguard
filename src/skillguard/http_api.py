"""Local FastAPI surface for the SkillGuard workbench.

The HTTP layer is deliberately small: SQLite is the source of truth, audit
workers persist every timeline item before it is streamed, and optional layers
fail closed without changing static findings.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import mimetypes
import os
import platform
import shutil
import stat
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse

from skillguard import fixtures
from skillguard.audit import Evidence, Finding, ParseError, RiskCategory, SCORE_VERSION, Severity, SkillFile, parse_skill, run_static, score_findings
from skillguard.llm import LLMConfig, review_skill
from skillguard.sandbox import CONSENT_VERSION, run_dynamic
from skillguard.storage import NotFoundError, SQLiteStore, StorageError

MAX_FILES = 500
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 10 * 1024 * 1024


def _dynamic_backend() -> str | None:
    """Return the locally available dynamic runner backend.

    The API exposes executable availability only; the runner still performs its
    own daemon/image or namespace preflight before executing a snapshot. Docker
    takes precedence for parity with the production container path, while Linux
    hosts without Docker can advertise bubblewrap when both bwrap and strace are
    installed.
    """
    if shutil.which(os.environ.get("SKILLGUARD_DOCKER", "docker")):
        return "docker"
    if platform.system() == "Linux" and shutil.which(os.environ.get("SKILLGUARD_BWRAP", "bwrap")) and shutil.which("strace"):
        return "bubblewrap"
    return None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _err(code: str, message: str, field: str | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {"code": code, "message": message}
    if field:
        item["field"] = field
    return {"error": item}


def _raise(status: int, code: str, message: str, field: str | None = None) -> None:
    raise HTTPException(status_code=status, detail=_err(code, message, field))


def _skill_view(skill: Mapping[str, Any], detail: bool = False) -> dict[str, Any]:
    keys = ("id", "name", "description", "source", "origin_path", "enabled", "risk_score", "risk_level", "last_audited_at", "file_count", "content_sha256", "created_at", "updated_at")
    result = {key: skill.get(key) for key in keys}
    if detail:
        files = list(skill.get("files", []) or [])
        md = next((row for row in files if row.get("path") == "SKILL.md"), {})
        result.update(
            skill_md=md.get("text_content", ""),
            files=[{"path": row.get("path"), "content": row.get("text_content"), "binary": bool(row.get("binary"))} for row in files],
            file_tree=[{key: row.get(key) for key in ("path", "media_type", "byte_size", "binary", "line_count")} for row in files],
            capabilities=list((skill.get("metadata") or {}).get("permissions", [])),
            metadata=skill.get("metadata", {}),
        )
    return result


def _file_records(files: list[SkillFile]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for file in files:
        raw = file.content if isinstance(file.content, bytes) else file.content.encode("utf-8")
        if file.binary or file.text is None:
            rows.append({"path": file.path, "media_type": file.media_type, "bytes": raw, "binary": True, "line_count": 0})
        else:
            rows.append({"path": file.path, "media_type": file.media_type, "text_content": file.text, "binary": False, "line_count": file.line_count})
    return rows


def _snapshot(skill: Mapping[str, Any]) -> dict[str, str | bytes]:
    files: dict[str, str | bytes] = {}
    for row in skill.get("files", []) or []:
        path = str(row["path"])
        if row.get("binary"):
            encoded = row.get("binary_content_base64")
            files[path] = base64.b64decode(encoded) if encoded else bytes(row.get("bytes", b""))
        else:
            files[path] = str(row.get("text_content", ""))
    return files


def _read_directory(raw: str) -> tuple[list[SkillFile], str]:
    supplied = Path(raw).expanduser()
    if supplied.is_symlink():
        raise ParseError("symlink_not_allowed", "The selected directory cannot be a symbolic link.")
    try:
        root = supplied.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ParseError("directory_unavailable", "The selected directory is unavailable.") from exc
    if not root.is_dir():
        raise ParseError("not_a_directory", "The selected path is not a directory.")
    files: list[SkillFile] = []
    total = 0
    for folder, dirs, names in os.walk(root, followlinks=False):
        current = Path(folder)
        for name in dirs:
            if (current / name).is_symlink():
                raise ParseError("symlink_not_allowed", "Symbolic links are not imported.")
        for name in names:
            path = current / name
            rel = path.relative_to(root).as_posix()
            try:
                info = path.lstat()
            except OSError as exc:
                raise ParseError("file_unavailable", "A file could not be read.", path=rel) from exc
            if stat.S_ISLNK(info.st_mode):
                raise ParseError("symlink_not_allowed", "Symbolic links are not imported.", path=rel)
            if not stat.S_ISREG(info.st_mode):
                raise ParseError("special_file_not_allowed", "Non-regular files are not imported.", path=rel)
            if len(files) >= MAX_FILES or info.st_size > MAX_FILE_BYTES:
                raise ParseError("package_limit", "The selected package exceeds the import limit.", path=rel)
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                descriptor = os.open(path, flags)
                with os.fdopen(descriptor, "rb") as stream:
                    opened = os.fstat(stream.fileno())
                    if not stat.S_ISREG(opened.st_mode) or opened.st_ino != info.st_ino or opened.st_dev != info.st_dev:
                        raise ParseError("file_changed", "A file changed while the package was being imported.", path=rel)
                    raw_bytes = stream.read(MAX_FILE_BYTES + 1)
            except OSError as exc:
                raise ParseError("file_unavailable", "A file could not be safely opened.", path=rel) from exc
            if len(raw_bytes) > MAX_FILE_BYTES:
                raise ParseError("package_limit", "The selected package exceeds the import limit.", path=rel)
            total += len(raw_bytes)
            if total > MAX_TOTAL_BYTES:
                raise ParseError("package_too_large", "The selected package exceeds the size limit.")
            binary_suffixes = {".bin", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".sqlite", ".db", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".wasm"}
            try:
                text = raw_bytes.decode("utf-8")
                binary = path.suffix.lower() in binary_suffixes or b"\0" in raw_bytes
                content: str | bytes = raw_bytes if binary else text
            except UnicodeDecodeError:
                content, binary = raw_bytes, True
            files.append(SkillFile(rel, content, mimetypes.guess_type(rel)[0] or "application/octet-stream", binary))
    if not files:
        raise ParseError("empty_package", "The selected directory contains no files.")
    return files, str(root)


def _markdown(report: Mapping[str, Any]) -> str:
    lines = [f"# SkillGuard audit report — {report.get('audit_id', '')}", "", f"Risk: {report.get('risk_level', 'unknown')} ({report.get('risk_score', 0)}/100)", f"Verdict: {report.get('verdict', 'incomplete')}", "", str(report.get("summary", "")), "", "## Findings", ""]
    for finding in report.get("findings", []) or []:
        evidence = finding.get("evidence", {})
        lines += [f"### [{str(finding.get('severity', 'info')).upper()}] {finding.get('title', '')}", f"Category: {finding.get('category', 'unknown')} · Source: {finding.get('source', 'static')}", f"Evidence: {evidence.get('path', '')}:{evidence.get('line_start', '')}", str(finding.get("why_it_matters", "")), f"Fix: {finding.get('remediation', '')}", "", "    " + str(evidence.get("snippet", "")).replace("\n", "\n    "), ""]
    if not report.get("findings"):
        lines.append("No known findings from enabled checks; this is not a guarantee of safety.")
    return "\n".join(lines) + "\n"

def _typed_findings(items: list[Mapping[str, Any]]) -> list[Finding]:
    result: list[Finding] = []
    for item in items:
        evidence_data = item.get("evidence") or {}
        evidence = Evidence(
            path=str(evidence_data.get("path") or "runtime://unknown"),
            line_start=evidence_data.get("line_start"),
            line_end=evidence_data.get("line_end"),
            snippet=str(evidence_data.get("snippet") or "")[:500],
            observed_event=evidence_data.get("observed_event"),
        )
        result.append(Finding(
            id=str(item.get("id") or ""), rule_id=str(item.get("rule_id") or ""),
            source=str(item.get("source") or "static"), severity=Severity(str(item.get("severity") or "info")),
            category=RiskCategory(str(item.get("category") or "runtime_behavior")), title=str(item.get("title") or "Finding"),
            why_it_matters=str(item.get("why_it_matters") or ""), remediation=str(item.get("remediation") or ""),
            evidence=evidence, confidence=float(item.get("confidence", 1.0)), fingerprint=str(item.get("fingerprint") or item.get("id") or ""),
        ))
    return result

def _verdict_for_score(score: Any) -> str:
    if score.incomplete and score.score == 0:
        return "incomplete"
    if score.level.value == "critical":
        return "critical_risk"
    if score.level.value == "high":
        return "high_risk"
    return "review_recommended" if score.score else "no_known_findings"

def _all_skills(store: SQLiteStore, *, query: str, risk: str, enabled: str, sort: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    offset = 0
    risk_filter = None if risk == "all" else risk
    enabled_filter = None if enabled == "all" else enabled == "enabled"
    sort_field = {"updated": "updated_at", "risk": "risk_score", "name": "name"}.get(sort, "updated_at")
    while True:
        page, total = store.list_skills(query=query or None, risk=risk_filter, enabled=enabled_filter,
                                       sort=sort_field, descending=sort != "name", limit=200, offset=offset)
        rows.extend(page)
        offset += len(page)
        if not page or offset >= total:
            return rows


def create_api(store: SQLiteStore | None = None, *, version: str = "0.1.0", fixtures_module: Any = fixtures) -> FastAPI:
    store = store or SQLiteStore()
    app = FastAPI(title="SkillGuard API", version=version, docs_url="/api/docs", redoc_url=None)
    app.state.store = store
    app.state.tasks: dict[str, asyncio.Task[Any]] = {}

    @app.exception_handler(HTTPException)
    async def _http_error(_request: Request, exc: HTTPException) -> Response:
        body = exc.detail if isinstance(exc.detail, dict) and "error" in exc.detail else _err("request_failed", str(exc.detail))
        return Response(json.dumps(body), status_code=exc.status_code, media_type="application/json")

    @app.get("/health", include_in_schema=False)
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": version}

    @app.get("/api/v1/overview")
    async def overview() -> dict[str, Any]:
        data = store.overview()
        total = int(data.get("skill_count", 0))
        weights = {"critical": 95, "high": 75, "moderate": 50, "low": 20, "clear": 0, "unknown": 50}
        weighted = sum(int(n) * weights.get(level, 50) for level, n in (data.get("risk_distribution") or {}).items())
        return {**data, "posture_score": round(100 - weighted / total) if total else None}

    @app.get("/api/v1/skills")
    async def list_skills(q: str | None = Query(None, max_length=200), risk: str | None = None, enabled: bool | None = None, sort: str = "updated_at", order: str = "desc", limit: int = Query(50, ge=1, le=200), cursor: str | None = None) -> dict[str, Any]:
        try:
            offset = int(base64.urlsafe_b64decode((cursor or "MA") + "==").decode()) if cursor else 0
            if offset < 0:
                raise ValueError
        except Exception as exc:
            _raise(422, "invalid_cursor", "Cursor is invalid.", "cursor")
            raise exc
        if risk and risk not in {"clear", "low", "moderate", "high", "critical", "unknown"}:
            _raise(422, "invalid_risk", "Risk filter is invalid.", "risk")
        items, total = store.list_skills(query=q, risk=risk, enabled=enabled, sort=sort, descending=order == "desc", limit=limit, offset=offset)
        next_offset = offset + len(items)
        next_cursor = base64.urlsafe_b64encode(str(next_offset).encode()).decode().rstrip("=") if next_offset < total else None
        return {"items": [_skill_view(item) for item in items], "next_cursor": next_cursor, "total": total}

    @app.post("/api/v1/skills/import", status_code=201)
    async def import_skill(body: dict[str, Any]) -> dict[str, Any]:
        kind = body.get("kind") if isinstance(body, dict) else None
        origin = None
        try:
            if kind == "paste":
                text = body.get("skill_md")
                if not isinstance(text, str) or len(text.encode()) > MAX_FILE_BYTES:
                    _raise(422, "invalid_skill_md", "skill_md is required and must be within the size limit.", "skill_md")
                files, source = [SkillFile("SKILL.md", text, "text/markdown")], "pasted"
                name_override = body.get("name")
            elif kind == "directory":
                files, origin = _read_directory(str(body.get("path", "")))
                source, name_override = "directory", None
            elif kind == "example":
                example = fixtures_module.get_example(str(body.get("example_id", "")))
                files = [SkillFile(path, content, mimetypes.guess_type(path)[0] or "text/plain") for path, content in example["files"].items()]
                source, name_override = "example", example.get("name")
            else:
                _raise(422, "invalid_import_kind", "Choose directory, paste, or example import.", "kind")
            parsed = parse_skill(files)
            metadata = dict(parsed.frontmatter)
            metadata["permissions"] = list(parsed.metadata.permissions)
            metadata["declared_capabilities"] = list(parsed.metadata.declared_capabilities)
            if kind == "example":
                metadata["example"] = {"id": example["id"], "simulated_risk": bool(example.get("simulated_risk")), "safety_note": example.get("safety_note")}
            now = _now()
            skill = {"id": str(uuid.uuid4()), "name": str(name_override or parsed.metadata.name), "description": parsed.metadata.description, "source": source, "origin_path": origin, "enabled": True, "risk_score": 0, "risk_level": "unknown", "content_sha256": parsed.content_sha256, "created_at": now, "updated_at": now, "metadata": metadata}
            return _skill_view(store.create_skill(skill, _file_records(list(parsed.files))), detail=True)
        except KeyError:
            _raise(404, "example_not_found", "That example does not exist.", "example_id")
        except ParseError as exc:
            _raise(422, exc.code, str(exc), exc.path)
        except StorageError as exc:
            _raise(422, "storage_validation", str(exc))

    @app.get("/api/v1/examples")
    async def examples() -> dict[str, Any]:
        return {"items": fixtures_module.list_examples()}

    @app.get("/api/v1/skills/{skill_id}")
    async def detail(skill_id: str) -> dict[str, Any]:
        skill = store.get_skill(skill_id, include_files=True)
        if skill is None:
            _raise(404, "skill_not_found", "Skill not found.")
        reports, total = store.list_reports(skill_id, limit=50, offset=0)
        result = _skill_view(skill, detail=True)
        result["audit_history"], result["audit_history_total"] = reports, total
        return result

    @app.patch("/api/v1/skills/{skill_id}")
    async def toggle(skill_id: str, body: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(body.get("enabled"), bool):
            _raise(422, "invalid_enabled", "enabled must be a boolean.", "enabled")
        try:
            return _skill_view(store.update_enabled(skill_id, body["enabled"]))
        except NotFoundError:
            _raise(404, "skill_not_found", "Skill not found.")

    @app.delete("/api/v1/skills/{skill_id}", status_code=204)
    async def delete(skill_id: str) -> Response:
        try:
            store.delete_skill(skill_id)
        except NotFoundError:
            _raise(404, "skill_not_found", "Skill not found.")
        return Response(status_code=204)

    async def worker(audit_id: str, request: dict[str, Any]) -> None:
        report = store.require_report(audit_id)
        try:
            def emit(event_type: str, data: Mapping[str, Any]) -> None:
                store.append_event(audit_id, event_type, data)
            skill = store.require_skill(str(request["skill_id"]), include_files=True)
            files = _snapshot(skill)
            started = _now()
            report.update(status="running", started_at=started, stages=[], findings=[])
            store.save_report(report)
            parsed = await asyncio.to_thread(parse_skill, files)
            report["coverage"] = parsed.coverage.to_dict()
            report["stages"].append({"id": "parse", "status": "complete", "started_at": started, "finished_at": _now(), "duration_ms": 0, "detail": "Validated frozen snapshot."})
            store.save_report(report); emit("stage_completed", {"stage_id": "parse"})
            findings: list[dict[str, Any]] = []
            def on_event(kind: str, data: dict[str, Any]) -> None:
                if kind == "rule_started":
                    report["stages"].append({"id": "static:" + str(data["rule_id"]), "status": "running", "started_at": _now(), "finished_at": None, "duration_ms": None, "detail": data.get("title", "")})
                    store.save_report(report); emit("stage_started", {"stage_id": report["stages"][-1]["id"], **data})
                elif kind == "finding":
                    item = dict(data["finding"])
                    if not any(x.get("fingerprint") == item.get("fingerprint") for x in findings):
                        findings.append(item); report["findings"] = list(findings); store.save_report(report); emit("finding", {"finding": item})
                elif kind == "rule_completed":
                    stage_id = "static:" + str(data["rule_id"])
                    for stage in report["stages"]:
                        if stage["id"] == stage_id:
                            stage.update(status="complete", finished_at=_now(), duration_ms=0)
                    store.save_report(report); emit("rule_completed", data); emit("stage_completed", {"stage_id": stage_id, **data})
            static = await asyncio.to_thread(run_static, parsed, parsed.metadata, on_event)
            findings = [item.to_dict() for item in static]
            report["findings"] = findings
            score = score_findings(static, parsed.coverage)
            report.update(risk_score=score.score, risk_level=score.level.value, verdict=_verdict_for_score(score), summary=f"{len(findings)} finding(s); deterministic risk score {score.score}/100 ({score.level.value}).")
            if score.incomplete:
                report["summary"] += " Binary or otherwise incomplete coverage means no-finding results are not conclusive."
            report["stages"].append({"id": "static", "status": "complete", "started_at": _now(), "finished_at": _now(), "duration_ms": 0, "detail": "All registered static rules completed."})
            emit("stage_completed", {"stage_id": "static"})
            dynamic_started = time.monotonic()
            if request.get("dynamic_enabled"):
                emit("stage_started", {"stage_id": "dynamic"})
                dynamic_result = await asyncio.to_thread(
                    run_dynamic, files, parsed.content_sha256,
                    dynamic_enabled=True, dynamic_consent=bool(request.get("dynamic_consent")),
                    consent_version=request.get("consent_version"),
                )
                report["dynamic"] = dynamic_result.to_dict()
                report["stages"].append({"id": "dynamic", "status": "complete" if dynamic_result.status == "complete" else "failed", "started_at": _now(), "finished_at": _now(), "duration_ms": int((time.monotonic() - dynamic_started) * 1000), "detail": dynamic_result.detail or dynamic_result.collector_status})
                for event in dynamic_result.events:
                    item = event.to_dict()
                    if event.kind in {"network_attempt", "file_write"}:
                        evidence = {"path": event.source_path or "runtime://trace", "line_start": event.source_line, "line_end": event.source_line, "snippet": event.command or event.path or event.target or event.result or event.kind, "observed_event": item}
                        fingerprint = hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()
                        finding = {"id": f"dynamic:{fingerprint[:24]}", "rule_id": "SG-DYNAMIC-EVENT", "source": "dynamic", "severity": "medium" if event.kind == "network_attempt" else "info", "category": "runtime_behavior", "title": f"Observed {event.kind.replace('_', ' ')}", "why_it_matters": "This behavior was observed in the isolated runtime; it does not establish that a network operation succeeded.", "remediation": "Review whether this runtime behavior is necessary and declared for this skill.", "evidence": evidence, "confidence": 1.0, "fingerprint": fingerprint}
                        findings.append(finding)
                        report["findings"] = findings
                        store.save_report(report); emit("finding", {"finding": finding})
                emit("stage_completed", {"stage_id": "dynamic", "status": report["stages"][-1]["status"]})
            else:
                report["dynamic"] = {"requested": False, "consented": False, "executed": False, "events": [], "collector_status": "not_requested"}
                report["stages"].append({"id": "dynamic", "status": "skipped", "started_at": None, "finished_at": None, "duration_ms": None, "detail": "Not requested."})
                emit("stage_completed", {"stage_id": "dynamic"})
            store.save_report(report)
            llm_result = await asyncio.to_thread(review_skill, {k: v for k, v in files.items() if isinstance(v, str)}, findings, requested=bool(request.get("llm_enabled")), config=LLMConfig.from_env())
            report["llm"] = llm_result.to_dict()
            known = {str(item.get("fingerprint")) for item in findings}
            for item in llm_result.new_findings:
                if str(item.get("fingerprint")) not in known:
                    findings.append(dict(item)); known.add(str(item.get("fingerprint")))
                    report["findings"] = findings
                    emit("finding", {"finding": item})
            merged_findings = []
            seen = set()
            for item in findings:
                fingerprint = str(item.get("fingerprint") or item.get("id"))
                if fingerprint not in seen:
                    merged_findings.append(item); seen.add(fingerprint)
            findings = merged_findings
            report["findings"] = findings
            score_source = score_findings(_typed_findings(findings), parsed.coverage)
            report.update(risk_score=score_source.score, risk_level=score_source.level.value, verdict=_verdict_for_score(score_source))
            report["stages"].append({"id": "llm", "status": "complete" if llm_result.status == "complete" else "skipped", "started_at": _now(), "finished_at": _now(), "duration_ms": 0, "detail": llm_result.note or llm_result.status})
            emit("stage_completed", {"stage_id": "llm", "status": report["stages"][-1]["status"]})
            audit_partial = score_source.incomplete or (request.get("dynamic_enabled") and report["dynamic"].get("collector_status") != "complete")
            report["stages"].append({"id": "report", "status": "failed" if audit_partial else "complete", "started_at": _now(), "finished_at": _now(), "duration_ms": 0, "detail": "Report generated; inspect coverage and stage details for incomplete layers." if audit_partial else "Report generated and persisted."})
            report.update(status="partial" if audit_partial else "complete", finished_at=_now())
            if audit_partial and not findings:
                report["verdict"] = "incomplete"
                report["summary"] += " Coverage or an explicitly requested audit layer was incomplete."
            store.save_report(report); emit("stage_completed", {"stage_id": "report"}); emit("audit_completed", {"audit_id": audit_id, "status": report["status"]})
        except Exception as exc:
            report.update(status="failed", finished_at=_now(), verdict="incomplete", summary="Audit failed before completion.")
            report["stages"].append({"id": "report", "status": "failed", "started_at": _now(), "finished_at": _now(), "duration_ms": 0, "detail": "Audit failed."})
            store.save_report(report); store.append_event(audit_id, "audit_failed", {"audit_id": audit_id, "error": "audit failed"})

    @app.on_event("startup")
    async def recover_pending_audits() -> None:
        for pending in store.list_pending_reports():
            audit_id = str(pending.get("audit_id") or "")
            if not audit_id:
                continue
            # A process may have stopped during an optional external/runtime stage.
            # Do not replay it implicitly on restart; leave an explicit partial report
            # and let the user start a fresh, consented audit.
            now = _now()
            for stage in pending.get("stages", []) or []:
                if stage.get("status") == "running":
                    stage.update(status="failed", finished_at=now, detail="The server stopped during this stage.")
            dynamic = dict(pending.get("dynamic") or {})
            if dynamic.get("requested") and not dynamic.get("executed"):
                dynamic.update(collector_status="partial", detail="The server stopped before the requested sandbox stage completed.")
                pending["dynamic"] = dynamic
            llm = dict(pending.get("llm") or {})
            if llm.get("requested") and llm.get("status") in {"not_requested", "running"}:
                llm.update(status="unavailable", note="The server stopped before optional review completed.")
                pending["llm"] = llm
            pending.update(status="partial", finished_at=now, verdict="incomplete", summary="Audit interrupted by server restart. Start a new audit to retry unfinished optional stages.")
            pending.setdefault("stages", []).append({"id": "report", "status": "failed", "started_at": now, "finished_at": now, "duration_ms": 0, "detail": "The report was marked partial after an interrupted run."})
            store.save_report(pending)
            store.append_event(audit_id, "audit_failed", {"audit_id": audit_id, "error": "audit interrupted by server restart"})

    @app.post("/api/v1/audits", status_code=202)
    async def create_audit(body: dict[str, Any]) -> dict[str, Any]:
        skill_id = str(body.get("skill_id", ""))
        skill = store.get_skill(skill_id, include_files=True)
        if skill is None:
            _raise(404, "skill_not_found", "Skill not found.")
        dynamic = bool(body.get("dynamic_enabled", False))
        if dynamic and not (body.get("dynamic_consent") is True and body.get("consent_version") == CONSENT_VERSION):
            _raise(422, "dynamic_consent_required", "Explicit current-version consent is required for dynamic audit.")
        audit_id = str(uuid.uuid4()); now = _now()
        report = {"schema_version": "1", "audit_id": audit_id, "skill_id": skill_id, "content_sha256": skill["content_sha256"], "started_at": None, "finished_at": None, "status": "queued", "risk_score": 0, "risk_level": "unknown", "score_version": SCORE_VERSION, "verdict": "incomplete", "coverage": {"files_total": 0, "text_files_scanned": 0, "binary_files_unscanned": 0, "truncated": False}, "stages": [], "findings": [], "summary": "Audit queued.", "dynamic": {"requested": dynamic, "consented": dynamic, "executed": False, "events": [], "collector_status": "not_requested"}, "llm": {"requested": bool(body.get("llm_enabled", False)), "status": "not_requested", "model": None, "summary": None}, "created_at": now}
        store.save_report(report); store.append_event(audit_id, "stage_started", {"stage_id": "parse"})
        task = asyncio.create_task(worker(audit_id, {"skill_id": skill_id, "dynamic_enabled": dynamic, "dynamic_consent": dynamic, "consent_version": body.get("consent_version"), "llm_enabled": bool(body.get("llm_enabled", False))}))
        app.state.tasks[audit_id] = task
        return {"audit_id": audit_id, "events_url": f"/api/v1/audits/{audit_id}/events", "report_url": f"/api/v1/audits/{audit_id}"}

    @app.get("/api/v1/audits/{audit_id}")
    async def report(audit_id: str) -> dict[str, Any]:
        item = store.get_report(audit_id)
        if item is None:
            _raise(404, "audit_not_found", "Audit not found.")
        return item

    @app.get("/api/v1/audits/{audit_id}/events")
    async def events(audit_id: str, last_event_id: str | None = Header(None, alias="Last-Event-ID")) -> StreamingResponse:
        if store.get_report(audit_id) is None:
            _raise(404, "audit_not_found", "Audit not found.")
        try:
            after = int(last_event_id or 0)
        except ValueError:
            after = 0
        async def stream():
            cursor = after
            idle = 0
            while idle < 600:
                rows = store.list_events(audit_id, after_sequence=cursor)
                if rows:
                    idle = 0
                    for row in rows:
                        cursor = row["sequence"]
                        yield f"id: {cursor}\nevent: {row['event_type']}\ndata: {json.dumps(row['data'], ensure_ascii=False)}\n\n"
                    current = store.get_report(audit_id) or {}
                    if current.get("status") in {"complete", "partial", "failed"}:
                        break
                else:
                    idle += 1
                    current = store.get_report(audit_id) or {}
                    if current.get("status") in {"complete", "partial", "failed"}:
                        break
                await asyncio.sleep(0.05)
        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.get("/api/v1/skills/{skill_id}/audits")
    async def skill_audits(skill_id: str, limit: int = Query(50, ge=1, le=200), cursor: int = Query(0, ge=0)) -> dict[str, Any]:
        if store.get_skill(skill_id) is None:
            _raise(404, "skill_not_found", "Skill not found.")
        reports, total = store.list_reports(skill_id, limit=limit, offset=cursor)
        return {"items": reports, "audits": reports, "total": total, "next_cursor": cursor + len(reports) if cursor + len(reports) < total else None}

    @app.get("/api/v1/audits/{audit_id}/export")
    async def export(audit_id: str, format: str = Query("json")) -> Response:
        item = store.get_report(audit_id)
        if item is None:
            _raise(404, "audit_not_found", "Audit not found.")
        if format == "json":
            return Response(json.dumps(item, ensure_ascii=False, sort_keys=True, indent=2) + "\n", media_type="application/json", headers={"Content-Disposition": f'attachment; filename="skillguard-{audit_id}.json"'})
        if format == "markdown":
            return Response(_markdown(item), media_type="text/markdown; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="skillguard-{audit_id}.md"'})
        _raise(422, "invalid_export_format", "format must be json or markdown.", "format")

    @app.get("/api/v1/config/audit")
    async def config() -> dict[str, Any]:
        llm = LLMConfig.from_env()
        backend = _dynamic_backend()
        available = backend is not None
        return {"llm_configured": llm.configured, "model": llm.model, "dynamic_available": available, "consent_version": CONSENT_VERSION, "llm": llm.public_status(), "dynamic": {"available": available, "backend": backend, "consent_version": CONSENT_VERSION}}

    return app


__all__ = ["create_api"]
