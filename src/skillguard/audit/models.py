"""Typed contracts for the SkillGuard audit engine."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
import math
import re
from typing import Any, Mapping


class ValueEnum(str, Enum):
    def __str__(self) -> str:
        return self.value


class Severity(ValueEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RiskCategory(ValueEnum):
    SHELL_COMMAND = "shell_command"
    NETWORK_EXFILTRATION = "network_exfiltration"
    CREDENTIAL_ACCESS = "credential_access"
    PROMPT_INJECTION = "prompt_injection"
    FILE_SCOPE = "file_scope"
    OBFUSCATION = "obfuscation"
    REMOTE_EXECUTION = "remote_execution"
    SUPPLY_CHAIN = "supply_chain"
    PERMISSION_MISMATCH = "permission_mismatch"
    RUNTIME_BEHAVIOR = "runtime_behavior"
    LLM_REVIEW = "llm_review"


class RiskLevel(ValueEnum):
    CLEAR = "clear"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class AuditStatus(ValueEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class SkillFile:
    path: str
    content: str | bytes
    media_type: str = "text/plain"
    binary: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.path, str) or not self.path or "\x00" in self.path or "\\" in self.path:
            raise ValueError("SkillFile path must be a non-empty relative POSIX path")
        if self.path.startswith("/") or re.match(r"^[A-Za-z]:", self.path) or any(part in {".", "..", ""} for part in self.path.split("/")):
            raise ValueError("Unsafe file path: path must not be absolute or traverse directories")
        if not isinstance(self.content, (str, bytes)):
            raise TypeError("SkillFile content must be str or bytes")

    @property
    def byte_size(self) -> int:
        return len(self.content if isinstance(self.content, bytes) else self.content.encode("utf-8"))

    @property
    def text(self) -> str | None:
        if self.binary:
            return None
        if isinstance(self.content, bytes):
            try:
                return self.content.decode("utf-8")
            except UnicodeDecodeError:
                return None
        return self.content

    @property
    def line_count(self) -> int:
        text = self.text
        return 0 if text is None or text == "" else len(text.splitlines())

    def to_dict(self, include_content: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "path": self.path,
            "media_type": self.media_type,
            "byte_size": self.byte_size,
            "binary": self.binary,
            "line_count": self.line_count,
        }
        if include_content and self.text is not None:
            result["content"] = self.text
        return result


@dataclass(frozen=True)
class SkillMetadata:
    name: str
    description: str = ""
    permissions: tuple[str, ...] = ()
    declared_capabilities: tuple[str, ...] = ()
    raw_frontmatter: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Coverage:
    files_total: int
    text_files_scanned: int
    binary_files_unscanned: int = 0
    truncated: bool = False
    parse_complete: bool = True
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if min(self.files_total, self.text_files_scanned, self.binary_files_unscanned) < 0:
            raise ValueError("coverage counts cannot be negative")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ParsedSkill:
    metadata: SkillMetadata
    files: tuple[SkillFile, ...]
    skill_md_body: str
    content_sha256: str
    frontmatter: Mapping[str, Any] = field(default_factory=dict)
    coverage: Coverage = field(default_factory=lambda: Coverage(0, 0))
    parse_errors: tuple[str, ...] = ()

    def file_map(self) -> dict[str, SkillFile]:
        return {f.path: f for f in self.files}


@dataclass(frozen=True)
class Evidence:
    path: str
    line_start: int | None
    line_end: int | None
    snippet: str
    observed_event: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.path, str) or not self.path:
            raise ValueError("evidence path is required")
        if (self.line_start is None) != (self.line_end is None):
            raise ValueError("evidence line range must be both present or both absent")
        if self.line_start is not None and (self.line_start < 1 or self.line_end < self.line_start):
            raise ValueError("evidence line range is invalid")
        if len(self.snippet) > 500:
            raise ValueError("evidence snippet exceeds 500 characters")

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "path": self.path,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "snippet": self.snippet,
        }
        if self.observed_event is not None:
            result["observed_event"] = dict(self.observed_event)
        return result


@dataclass(frozen=True)
class Finding:
    id: str
    rule_id: str
    source: str
    severity: Severity
    category: RiskCategory
    title: str
    why_it_matters: str
    remediation: str
    evidence: Evidence
    confidence: float = 1.0
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not 0 <= self.confidence <= 1 or not math.isfinite(self.confidence):
            raise ValueError("finding confidence must be finite and between 0 and 1")
        if self.source not in {"static", "dynamic", "llm"}:
            raise ValueError("finding source is invalid")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "source": self.source,
            "severity": self.severity.value,
            "category": self.category.value,
            "title": self.title,
            "why_it_matters": self.why_it_matters,
            "remediation": self.remediation,
            "evidence": self.evidence.to_dict(),
            "confidence": self.confidence,
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True)
class Stage:  # serializable report timeline entry
    id: str
    status: str = "pending"
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_ms: int | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        if self.status not in {"pending", "running", "complete", "skipped", "failed"}:
            raise ValueError("stage status is invalid")
        if self.duration_ms is not None and self.duration_ms < 0:
            raise ValueError("stage duration cannot be negative")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "duration_ms": self.duration_ms,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class AuditReport:
    schema_version: str
    audit_id: str
    skill_id: str
    content_sha256: str
    started_at: datetime
    finished_at: datetime | None
    status: AuditStatus
    risk_score: int
    risk_level: RiskLevel
    score_version: str
    verdict: str
    coverage: Coverage
    stages: tuple[Stage, ...]
    findings: tuple[Finding, ...]
    summary: str
    dynamic: Mapping[str, Any] = field(default_factory=dict)
    llm: Mapping[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        if not 0 <= self.risk_score <= 100:
            raise ValueError("risk score must be between 0 and 100")
        if len(self.content_sha256) != 64 or any(c not in "0123456789abcdef" for c in self.content_sha256):
            raise ValueError("report content hash must be lowercase SHA-256 hex")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "audit_id": self.audit_id,
            "skill_id": self.skill_id,
            "content_sha256": self.content_sha256,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "status": self.status.value,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "score_version": self.score_version,
            "verdict": self.verdict,
            "coverage": self.coverage.to_dict(),
            "stages": [stage.to_dict() for stage in self.stages],
            "findings": [finding.to_dict() for finding in self.findings],
            "summary": self.summary,
            "dynamic": dict(self.dynamic),
            "llm": dict(self.llm),
            "created_at": self.created_at.isoformat(),
        }
