"""SQLite persistence for the SkillGuard local-first workbench.

The storage layer accepts JSON-compatible dictionaries so it remains independent from
the audit, HTTP, and UI modules. Every imported skill is stored as an immutable file
snapshot identified by its content hash; reports and timeline events are appendable
and replayable across process restarts."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import math
import sqlite3
import uuid
from collections.abc import Iterable, Iterator, Mapping
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from skillguard.audit.scoring import SCORE_VERSION


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _loads(value: str | None, default: Any = None) -> Any:
    if value is None:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS skills (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL CHECK (source IN ('directory','pasted','example')),
    origin_path TEXT,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
    risk_level TEXT NOT NULL DEFAULT 'unknown',
    last_audited_at TEXT,
    file_count INTEGER NOT NULL DEFAULT 0,
    content_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_skills_updated ON skills(updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_skills_risk ON skills(risk_level);
CREATE INDEX IF NOT EXISTS idx_skills_enabled ON skills(enabled);

CREATE TABLE IF NOT EXISTS skill_snapshots (
    skill_id TEXT NOT NULL REFERENCES skills(id) ON DELETE CASCADE,
    content_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (skill_id, content_sha256)
);

CREATE TABLE IF NOT EXISTS skill_files (
    skill_id TEXT NOT NULL REFERENCES skills(id) ON DELETE CASCADE,
    content_sha256 TEXT NOT NULL,
    path TEXT NOT NULL,
    media_type TEXT NOT NULL DEFAULT 'text/plain',
    byte_size INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL,
    text_content TEXT,
    binary_content BLOB,
    binary INTEGER NOT NULL DEFAULT 0 CHECK (binary IN (0,1)),
    line_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (skill_id, content_sha256, path),
    FOREIGN KEY (skill_id, content_sha256) REFERENCES skill_snapshots(skill_id, content_sha256) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_reports (
    audit_id TEXT PRIMARY KEY,
    skill_id TEXT NOT NULL REFERENCES skills(id) ON DELETE CASCADE,
    content_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'unknown',
    verdict TEXT NOT NULL DEFAULT 'incomplete',
    score_version TEXT NOT NULL DEFAULT 'skillguard-score-v2',
    started_at TEXT,
    finished_at TEXT,
    report_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_skill ON audit_reports(skill_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_reports_hash ON audit_reports(skill_id, content_sha256);

CREATE TABLE IF NOT EXISTS audit_findings (
    audit_id TEXT NOT NULL REFERENCES audit_reports(audit_id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    source TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    why_it_matters TEXT NOT NULL,
    remediation TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0,
    evidence_json TEXT NOT NULL,
    finding_json TEXT NOT NULL,
    PRIMARY KEY (audit_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_findings_audit ON audit_findings(audit_id);

CREATE TABLE IF NOT EXISTS audit_events (
    audit_id TEXT NOT NULL REFERENCES audit_reports(audit_id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (audit_id, sequence),
    UNIQUE (audit_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_events_id ON audit_events(audit_id, event_id);

CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('schema_version', '1');
"""


class StorageError(RuntimeError):
    """Raised for storage contract violations."""


class NotFoundError(StorageError):
    """Raised when a requested object does not exist."""


class ContentMismatchError(StorageError):
    """Raised when a report does not match the imported snapshot hash."""


class SQLiteStore:
    """Small transaction-safe repository around one SQLite database file."""

    def __init__(self, path: str | Path = "skillguard.db") -> None:
        self.path = Path(path).expanduser()
        self._memory_uri: str | None = None
        self._keeper: sqlite3.Connection | None = None
        if str(path) == ":memory:":
            self._memory_uri = f"file:skillguard-{uuid.uuid4()}?mode=memory&cache=shared"
            self._keeper = sqlite3.connect(self._memory_uri, uri=True, isolation_level=None)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        target = self._memory_uri if self._memory_uri else self.path
        connection = sqlite3.connect(target, uri=self._memory_uri is not None, timeout=10, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        if self._memory_uri is None:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = NORMAL")
        return connection

    def _initialize(self) -> None:
        with self.connection() as db:
            db.executescript(SCHEMA)

    @contextlib.contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        db = self._connect()
        try:
            yield db
        finally:
            db.close()

    @contextlib.contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.execute("COMMIT")
        except Exception:
            with contextlib.suppress(Exception):
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    @staticmethod
    def _file_record(file: Mapping[str, Any]) -> dict[str, Any]:
        raw_path = str(file.get("path", "")).replace("\\", "/")
        pure_path = PurePosixPath(raw_path)
        path = pure_path.as_posix()
        if not raw_path or "\0" in raw_path or pure_path.is_absolute() or path in {".", ""} or ".." in pure_path.parts or ":" in pure_path.parts[0]:
            raise StorageError(f"invalid snapshot path: {path!r}")
        text = file.get("text_content", file.get("content"))
        explicit_binary = file.get("binary")
        binary = bool(explicit_binary) if explicit_binary is not None else text is None
        provided_bytes = file.get("bytes", file.get("binary_content", b""))
        if file.get("binary_content_base64") is not None:
            provided_bytes = file["binary_content_base64"]
        if file.get("raw_content_base64") is not None:
            provided_bytes = file["raw_content_base64"]
        if isinstance(provided_bytes, str):
            try:
                provided_bytes = base64.b64decode(provided_bytes, validate=True)
            except ValueError as exc:
                raise StorageError("binary content must be bytes or valid base64") from exc
        raw_input = bytes(provided_bytes or b"")
        if isinstance(text, bytes):
            raw = text
            if explicit_binary is None:
                try:
                    text = raw.decode("utf-8")
                    binary = False
                except UnicodeDecodeError:
                    text = None
                    binary = True
            else:
                text = None if binary else raw.decode("utf-8", errors="replace")
        elif text is not None and not isinstance(text, str):
            raise StorageError("text_content must be text, bytes, or null")
        elif isinstance(text, str):
            encoded_text = text.encode("utf-8")
            if raw_input:
                raw = raw_input
                if not binary and raw.decode("utf-8", errors="replace") != text:
                    raise StorageError(f"text content does not match source bytes for {path}")
            else:
                raw = encoded_text
        else:
            raw = raw_input
            if not raw and not any(key in file for key in ("bytes", "binary_content", "binary_content_base64", "raw_content_base64")):
                raise StorageError(f"file bytes are required for binary or unreadable file {path}")
        digest = hashlib.sha256(raw).hexdigest()
        if file.get("sha256") and str(file["sha256"]) != digest:
            raise StorageError(f"file hash mismatch for {path}")
        byte_size = len(raw)
        if file.get("byte_size") is not None and int(file["byte_size"]) != byte_size:
            raise StorageError(f"file size mismatch for {path}")
        return {
            "path": path,
            "media_type": str(file.get("media_type", "application/octet-stream" if binary else "text/plain")),
            "byte_size": byte_size,
            "sha256": digest,
            "text_content": text,
            # Retain the original bytes for integrity and future sandbox runs. The
            # response layer can still omit them from the normal JSON representation.
            "binary_content": raw,
            "binary": binary,
            "line_count": int(file.get("line_count", len(text.splitlines()) if text else 0)),
        }

    def upsert_skill(self, skill: Mapping[str, Any], files: Iterable[Mapping[str, Any]] = ()) -> dict[str, Any]:
        """Atomically create or replace a skill's immutable file snapshot."""
        now = str(skill.get("updated_at") or utc_now())
        skill_id = str(skill.get("id") or uuid.uuid4())
        source = str(skill.get("source", "pasted"))
        if source not in {"directory", "pasted", "example"}:
            raise StorageError(f"invalid source: {source}")
        records = [self._file_record(item) for item in files]
        if not any(item["path"] == "SKILL.md" for item in records):
            raise StorageError("SKILL.md is required")
        paths = [item["path"] for item in records]
        if len(paths) != len(set(paths)):
            raise StorageError("duplicate normalized snapshot path")
        path_set = set(paths)
        for path in paths:
            for parent in PurePosixPath(path).parents:
                if parent.as_posix() in path_set:
                    raise StorageError(f"snapshot path is both a file and a directory: {parent.as_posix()!r}")
        folded_paths = [path.casefold() for path in paths]
        if len(folded_paths) != len(set(folded_paths)):
            raise StorageError("snapshot paths collide case-insensitively")
        content_hash = self.compute_content_hash(records)
        if skill.get("content_sha256") and str(skill["content_sha256"]) != content_hash:
            raise StorageError("skill content hash does not match files")
        created = str(skill.get("created_at") or now)
        metadata = skill.get("metadata", skill.get("metadata_json", {}))
        if isinstance(metadata, str):
            metadata_json = metadata
        else:
            metadata_json = _json(metadata or {})
        row = {
            "id": skill_id, "name": str(skill.get("name") or "Untitled skill"),
            "description": str(skill.get("description") or ""), "source": source,
            "origin_path": skill.get("origin_path"), "enabled": int(bool(skill.get("enabled", True))),
            "risk_score": max(0, min(100, int(skill.get("risk_score", 0)))),
            "risk_level": str(skill.get("risk_level", "unknown")),
            "last_audited_at": skill.get("last_audited_at"), "file_count": len(records),
            "content_sha256": content_hash, "created_at": created, "updated_at": now,
            "metadata_json": metadata_json,
        }
        columns = tuple(row)
        placeholders = ",".join("?" for _ in columns)
        with self.transaction() as db:
            existing = db.execute("SELECT enabled, content_sha256, risk_score, risk_level, last_audited_at FROM skills WHERE id = ?", (skill_id,)).fetchone()
            if existing is not None and "enabled" not in skill:
                row["enabled"] = int(existing["enabled"])
            if existing is not None and existing["content_sha256"] == content_hash:
                for key in ("risk_score", "risk_level", "last_audited_at"):
                    if key not in skill:
                        row[key] = existing[key]
            db.execute(f"INSERT INTO skills ({','.join(columns)}) VALUES ({placeholders}) ON CONFLICT(id) DO UPDATE SET " + ",".join(f"{column}=excluded.{column}" for column in columns if column not in {"id", "created_at"}), tuple(row.values()))
            db.execute("INSERT OR IGNORE INTO skill_snapshots(skill_id,content_sha256,created_at) VALUES (?,?,?)", (skill_id, content_hash, now))
            db.executemany("INSERT INTO skill_files(skill_id,content_sha256,path,media_type,byte_size,sha256,text_content,binary_content,binary,line_count) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(skill_id,content_sha256,path) DO NOTHING", [(skill_id, content_hash, item["path"], item["media_type"], item["byte_size"], item["sha256"], item["text_content"], item["binary_content"], int(item["binary"]), item["line_count"]) for item in records])
        return self.get_skill(skill_id, include_files=True)  # type: ignore[return-value]

    @staticmethod
    def compute_content_hash(files: Iterable[Mapping[str, Any]]) -> str:
        """Return the stable snapshot digest used to bind reports to imported bytes.

        Files are sorted by normalized POSIX path; each contributes its UTF-8 path,
        NUL, an unsigned 8-byte big-endian content length, and its original bytes.
        The digest is independent of file enumeration and matches the sandbox digest.
        """
        records = [SQLiteStore._file_record(item) for item in files]
        digest = hashlib.sha256()
        for item in sorted(records, key=lambda item: str(item["path"])):
            content = item["binary_content"]
            digest.update(str(item["path"]).encode("utf-8"))
            digest.update(b"\0")
            digest.update(len(content).to_bytes(8, "big", signed=False))
            digest.update(content)
        return digest.hexdigest()

    @staticmethod
    def _skill_row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["enabled"] = bool(item["enabled"])
        item["metadata"] = _loads(item.pop("metadata_json", None), {})
        return item

    @staticmethod
    def _file_row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item.pop("skill_id", None)
        item["binary"] = bool(item["binary"])
        raw = item.pop("binary_content", None)
        if raw is not None and item["binary"]:
            item["binary_content_base64"] = base64.b64encode(raw).decode("ascii")
        elif raw is not None and item.get("text_content") is not None and raw != item["text_content"].encode("utf-8"):
            item["raw_content_base64"] = base64.b64encode(raw).decode("ascii")
        return item

    def create_skill(self, skill: Mapping[str, Any], files: Iterable[Mapping[str, Any]] = ()) -> dict[str, Any]:
        """Create a skill and its initial immutable snapshot in one transaction."""
        return self.upsert_skill(skill, files)

    def get_skill(self, skill_id: str, *, include_files: bool = False) -> dict[str, Any] | None:
        with self.connection() as db:
            row = db.execute("SELECT * FROM skills WHERE id = ?", (skill_id,)).fetchone()
            if row is None:
                return None
            result = self._skill_row(row)
            if include_files:
                result["files"] = [self._file_row(file) for file in db.execute("SELECT * FROM skill_files WHERE skill_id = ? AND content_sha256 = ? ORDER BY path", (skill_id, result["content_sha256"]))]
            return result

    def get_skill_snapshot(self, skill_id: str, content_sha256: str) -> list[dict[str, Any]] | None:
        """Load a frozen imported snapshot by its content hash, current or historical."""
        with self.connection() as db:
            exists = db.execute("SELECT 1 FROM skill_snapshots WHERE skill_id = ? AND content_sha256 = ?", (skill_id, content_sha256)).fetchone()
            if exists is None:
                return None
            rows = db.execute("SELECT * FROM skill_files WHERE skill_id = ? AND content_sha256 = ? ORDER BY path", (skill_id, content_sha256)).fetchall()
        return [self._file_row(row) for row in rows]

    def require_skill(self, skill_id: str, *, include_files: bool = False) -> dict[str, Any]:
        item = self.get_skill(skill_id, include_files=include_files)
        if item is None:
            raise NotFoundError(f"skill not found: {skill_id}")
        return item

    def list_skills(self, *, query: str | None = None, risk: str | None = None, enabled: bool | None = None, sort: str = "updated_at", descending: bool = True, limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        allowed_sort = {"updated_at", "created_at", "name", "risk_score", "last_audited_at"}
        sort = sort if sort in allowed_sort else "updated_at"
        clauses: list[str] = []
        values: list[Any] = []
        if query:
            clauses.append("(name LIKE ? OR description LIKE ?)")
            pattern = f"%{query}%"
            values.extend([pattern, pattern])
        if risk:
            clauses.append("risk_level = ?"); values.append(risk)
        if enabled is not None:
            clauses.append("enabled = ?"); values.append(int(enabled))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        direction = "DESC" if descending else "ASC"
        limit = max(1, min(500, int(limit))); offset = max(0, int(offset))
        with self.connection() as db:
            total = int(db.execute(f"SELECT COUNT(*) FROM skills{where}", tuple(values)).fetchone()[0])
            rows = db.execute(f"SELECT * FROM skills{where} ORDER BY {sort} {direction}, id ASC LIMIT ? OFFSET ?", (*values, limit, offset)).fetchall()
        return [self._skill_row(row) for row in rows], total

    def set_skill_enabled(self, skill_id: str, enabled: bool) -> dict[str, Any]:
        now = utc_now()
        with self.transaction() as db:
            result = db.execute("UPDATE skills SET enabled = ?, updated_at = ? WHERE id = ?", (int(enabled), now, skill_id))
            if result.rowcount != 1:
                raise NotFoundError(f"skill not found: {skill_id}")
        return self.require_skill(skill_id)

    def update_enabled(self, skill_id: str, enabled: bool) -> dict[str, Any]:
        return self.set_skill_enabled(skill_id, enabled)

    def delete_skill(self, skill_id: str) -> None:
        with self.transaction() as db:
            result = db.execute("DELETE FROM skills WHERE id = ?", (skill_id,))
            if result.rowcount != 1:
                raise NotFoundError(f"skill not found: {skill_id}")

    def save_report(self, report: Mapping[str, Any]) -> dict[str, Any]:
        """Persist a complete report and its findings atomically.

        The report is bound to the current imported snapshot hash. A stale report
        cannot overwrite a report for a changed skill.
        """
        audit_id = str(report.get("audit_id") or uuid.uuid4())
        skill_id = str(report.get("skill_id") or "")
        if not skill_id:
            raise StorageError("report skill_id is required")
        content_hash = str(report.get("content_sha256") or "")
        if not content_hash:
            raise StorageError("report content_sha256 is required")
        now = str(report.get("created_at") or utc_now())
        risk_score = int(report.get("risk_score", 0))
        if not 0 <= risk_score <= 100:
            raise StorageError("report risk_score must be between 0 and 100")
        with self.transaction() as db:
            skill = db.execute("SELECT content_sha256 FROM skills WHERE id = ?", (skill_id,)).fetchone()
            if skill is None:
                raise NotFoundError(f"skill not found: {skill_id}")
            snapshot = db.execute("SELECT 1 FROM skill_snapshots WHERE skill_id = ? AND content_sha256 = ?", (skill_id, content_hash)).fetchone()
            if snapshot is None:
                raise ContentMismatchError("report content hash does not match an imported skill snapshot")
            prior = db.execute("SELECT skill_id, content_sha256 FROM audit_reports WHERE audit_id = ?", (audit_id,)).fetchone()
            if prior is not None and (prior["skill_id"] != skill_id or prior["content_sha256"] != content_hash):
                raise ContentMismatchError("audit identity cannot be rebound to another skill snapshot")
            payload = dict(report)
            payload["audit_id"] = audit_id
            payload["skill_id"] = skill_id
            payload["content_sha256"] = content_hash
            db.execute("INSERT INTO audit_reports(audit_id,skill_id,content_sha256,status,risk_score,risk_level,verdict,score_version,started_at,finished_at,report_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(audit_id) DO UPDATE SET status=excluded.status,risk_score=excluded.risk_score,risk_level=excluded.risk_level,verdict=excluded.verdict,score_version=excluded.score_version,started_at=excluded.started_at,finished_at=excluded.finished_at,report_json=excluded.report_json", (audit_id, skill_id, content_hash, str(report.get("status", "complete")), risk_score, str(report.get("risk_level", "unknown")), str(report.get("verdict", "incomplete")), str(report.get("score_version", SCORE_VERSION)), report.get("started_at"), report.get("finished_at"), _json(payload), now))
            db.execute("DELETE FROM audit_findings WHERE audit_id = ?", (audit_id,))
            for finding in report.get("findings", []) or []:
                evidence = finding.get("evidence", {})
                finding_json = _json(finding)
                finding_digest = hashlib.sha256(finding_json.encode("utf-8")).hexdigest()
                finding_id = str(finding.get("id") or f"finding-{finding_digest[:20]}")
                fingerprint = str(finding.get("fingerprint") or finding_digest)
                confidence = float(finding.get("confidence", 0.0))
                if not math.isfinite(confidence) or not 0 <= confidence <= 1:
                    raise StorageError("finding confidence must be a finite number between 0 and 1")
                db.execute("INSERT INTO audit_findings(audit_id,finding_id,fingerprint,rule_id,source,severity,category,title,why_it_matters,remediation,confidence,evidence_json,finding_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (audit_id, finding_id, fingerprint, str(finding.get("rule_id", "")), str(finding.get("source", "static")), str(finding.get("severity", "info")), str(finding.get("category", "")), str(finding.get("title", "")), str(finding.get("why_it_matters", "")), str(finding.get("remediation", "")), confidence, _json(evidence), finding_json))
            if str(skill[0]) == content_hash:
                if report.get("finished_at"):
                    db.execute("UPDATE skills SET risk_score = ?, risk_level = ?, last_audited_at = ?, updated_at = ? WHERE id = ?", (risk_score, str(report.get("risk_level", "unknown")), report.get("finished_at"), now, skill_id))
                else:
                    db.execute("UPDATE skills SET risk_score = ?, risk_level = ?, updated_at = ? WHERE id = ?", (risk_score, str(report.get("risk_level", "unknown")), now, skill_id))
        return self.require_report(audit_id)

    def get_report(self, audit_id: str) -> dict[str, Any] | None:
        with self.connection() as db:
            row = db.execute("SELECT report_json FROM audit_reports WHERE audit_id = ?", (audit_id,)).fetchone()
            if row is None:
                return None
            report = _loads(row[0], {})
            return report

    def require_report(self, audit_id: str) -> dict[str, Any]:
        report = self.get_report(audit_id)
        if report is None:
            raise NotFoundError(f"audit report not found: {audit_id}")
        return report

    def list_pending_reports(self) -> list[dict[str, Any]]:
        """Return queued or running reports so a fresh process can resume them."""
        with self.connection() as db:
            rows = db.execute(
                "SELECT report_json FROM audit_reports WHERE status IN ('queued','running') ORDER BY created_at ASC"
            ).fetchall()
        return [_loads(row[0], {}) for row in rows]

    def list_reports(self, skill_id: str, *, limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        with self.connection() as db:
            total = int(db.execute("SELECT COUNT(*) FROM audit_reports WHERE skill_id = ?", (skill_id,)).fetchone()[0])
            ids = [row[0] for row in db.execute("SELECT audit_id FROM audit_reports WHERE skill_id = ? ORDER BY created_at DESC, audit_id DESC LIMIT ? OFFSET ?", (skill_id, max(1, min(500, limit)), max(0, offset)))]
        return [self.require_report(audit_id) for audit_id in ids], total

    def append_event(self, audit_id: str, event_type: str, data: Mapping[str, Any] | Any, *, event_id: str | None = None, created_at: str | None = None) -> dict[str, Any]:
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM audit_reports WHERE audit_id = ?", (audit_id,)).fetchone() is None:
                raise NotFoundError(f"audit report not found: {audit_id}")
            seq = int(db.execute("SELECT COALESCE(MAX(sequence), 0) + 1 FROM audit_events WHERE audit_id = ?", (audit_id,)).fetchone()[0])
            item = {"audit_id": audit_id, "sequence": seq, "event_id": event_id or str(uuid.uuid4()), "event_type": str(event_type), "data": data, "created_at": created_at or utc_now()}
            db.execute("INSERT INTO audit_events(audit_id,sequence,event_id,event_type,payload_json,created_at) VALUES(?,?,?,?,?,?)", (audit_id, seq, item["event_id"], item["event_type"], _json(data), item["created_at"]))
        return item

    def list_events(self, audit_id: str, *, after_sequence: int = 0, limit: int = 1000) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute("SELECT * FROM audit_events WHERE audit_id = ? AND sequence > ? ORDER BY sequence ASC LIMIT ?", (audit_id, max(0, int(after_sequence)), max(1, min(10000, int(limit))))).fetchall()
        return [{"audit_id": row["audit_id"], "sequence": row["sequence"], "event_id": row["event_id"], "event_type": row["event_type"], "data": _loads(row["payload_json"], {}), "created_at": row["created_at"]} for row in rows]

    def overview(self) -> dict[str, Any]:
        with self.connection() as db:
            total = int(db.execute("SELECT COUNT(*) FROM skills").fetchone()[0])
            enabled = int(db.execute("SELECT COUNT(*) FROM skills WHERE enabled = 1").fetchone()[0])
            distribution = {str(row[0]): int(row[1]) for row in db.execute("SELECT risk_level, COUNT(*) FROM skills GROUP BY risk_level")}
            recent = [_loads(row[0], {}) for row in db.execute("SELECT report_json FROM audit_reports ORDER BY created_at DESC LIMIT 10")]
        return {"skill_count": total, "enabled_count": enabled, "risk_distribution": distribution, "recent_audits": recent}


Store = SQLiteStore

__all__ = ["ContentMismatchError", "NotFoundError", "SQLiteStore", "StorageError", "Store", "utc_now"]
