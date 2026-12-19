"""Reproducible risk score and report construction."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .models import AuditReport, AuditStatus, Coverage, Finding, ParsedSkill, RiskLevel, Stage

SCORE_VERSION = "skillguard-score-v2"
_POINTS = {"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 1}
_SEVERITY_ORDER = {name: index for index, name in enumerate(("info", "low", "medium", "high", "critical"))}
# A noisy rule may retain every evidence row in the report, but its contribution
# to the posture score is bounded.  This keeps repeated instances reviewable
# without allowing one rule family to dominate the whole result.
RULE_POINT_CAP = 40


def _stage_datetime(value: Any) -> datetime | None:
    """Normalize API-shaped ISO timestamps before constructing a Stage."""
    if value is None or isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("stage timestamps must be ISO-8601 values") from exc
    raise TypeError("stage timestamps must be datetime, ISO-8601 string, or null")


@dataclass(frozen=True)
class ScoreResult:
    score: int
    level: RiskLevel
    unique_findings: int
    points_by_severity: Mapping[str, int]
    incomplete: bool
    version: str = SCORE_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_score": self.score,
            "risk_level": self.level.value,
            "unique_findings": self.unique_findings,
            "points_by_severity": dict(self.points_by_severity),
            "incomplete": self.incomplete,
            "score_version": self.version,
        }


def _coverage(value: Coverage | Mapping[str, Any]) -> Coverage:
    if isinstance(value, Coverage):
        return value
    return Coverage(
        files_total=int(value.get("files_total", 0)),
        text_files_scanned=int(value.get("text_files_scanned", 0)),
        binary_files_unscanned=int(value.get("binary_files_unscanned", 0)),
        truncated=bool(value.get("truncated", False)),
        parse_complete=bool(value.get("parse_complete", True)),
        errors=tuple(value.get("errors", ()) or ()),
    )


def _deduplicate(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.fingerprint or finding.id, []).append(finding)
    return tuple(
        sorted(
            (sorted(candidates, key=lambda f: (-_SEVERITY_ORDER.get(f.severity.value, -1), f.rule_id, f.id))[0] for candidates in grouped.values()),
            key=lambda f: (f.rule_id, f.evidence.path, f.evidence.line_start or 0, f.fingerprint, f.id),
        )
    )


def _points_for_rule(findings: Iterable[Finding]) -> dict[str, int]:
    """Allocate at most ``RULE_POINT_CAP`` points to one rule.

    Findings are already fingerprint-deduplicated before this helper runs.
    Higher severities are selected first.  If the final finding would cross the
    cap, only the remaining points are allocated to that severity.  The
    evidence remains available in the report even when a repeated finding
    contributes no additional score.
    """
    selected = {severity: 0 for severity in _POINTS}
    total = 0
    ordered = sorted(
        findings,
        key=lambda finding: (
            -_SEVERITY_ORDER.get(finding.severity.value, -1),
            finding.evidence.path,
            finding.evidence.line_start or 0,
            finding.fingerprint or finding.id,
        ),
    )
    for finding in ordered:
        severity = finding.severity.value
        points = _POINTS.get(severity)
        if points is None or total >= RULE_POINT_CAP:
            continue
        contribution = min(points, RULE_POINT_CAP - total)
        selected[severity] += contribution
        total += contribution
        if total == RULE_POINT_CAP:
            break
    return selected


def score_findings(findings: Iterable[Finding], coverage: Coverage | Mapping[str, Any]) -> ScoreResult:
    """Score fingerprint-unique findings with a per-rule contribution cap.

    ``skillguard-score-v2`` keeps the published severity weights, but groups
    findings by rule after fingerprint deduplication and limits each rule to
    :data:`RULE_POINT_CAP` points.  This preserves all evidence rows for review
    while preventing repeated matches from one rule from flooding the score.
    The final score remains capped at 100.
    """
    cov = _coverage(coverage)
    unique_findings = _deduplicate(findings)
    unique = {finding.fingerprint or finding.id: finding for finding in unique_findings}
    by_severity = {severity: 0 for severity in _POINTS}
    by_rule: dict[str, list[Finding]] = {}
    for finding in unique.values():
        by_rule.setdefault(finding.rule_id, []).append(finding)
    for rule_findings in by_rule.values():
        contribution = _points_for_rule(rule_findings)
        for severity, points in contribution.items():
            by_severity[severity] += points
    score = min(100, sum(by_severity.values()))
    incomplete = (
        not cov.parse_complete
        or cov.truncated
        or cov.binary_files_unscanned > 0
        or cov.files_total != cov.text_files_scanned + cov.binary_files_unscanned
        or bool(cov.errors)
    )
    if score == 0 and incomplete:
        level = RiskLevel.UNKNOWN
    elif score == 0:
        level = RiskLevel.CLEAR
    elif score < 20:
        level = RiskLevel.LOW
    elif score < 40:
        level = RiskLevel.MODERATE
    elif score < 70:
        level = RiskLevel.HIGH
    else:
        level = RiskLevel.CRITICAL
    return ScoreResult(score, level, len(unique), by_severity, incomplete)


def _verdict(score: ScoreResult) -> str:
    if score.incomplete and score.score == 0:
        return "incomplete"
    if score.level is RiskLevel.CRITICAL:
        return "critical_risk"
    if score.level is RiskLevel.HIGH:
        return "high_risk"
    if score.score:
        return "review_recommended"
    return "no_known_findings"


def build_report(
    *,
    audit_id: str,
    skill_id: str,
    parsed: ParsedSkill,
    findings: Iterable[Finding],
    started_at: datetime | None = None,
    finished_at: datetime | None = None,
    stages: Iterable[Stage | Mapping[str, Any]] = (),
    dynamic: Mapping[str, Any] | None = None,
    llm: Mapping[str, Any] | None = None,
    status: AuditStatus | str | None = None,
) -> AuditReport:
    ordered_findings = _deduplicate(findings)
    score = score_findings(ordered_findings, parsed.coverage)
    now = datetime.now(timezone.utc)
    start = started_at or now
    finish = finished_at or now
    stage_rows: list[Stage] = []
    for stage in stages:
        if isinstance(stage, Stage):
            stage_rows.append(stage)
        else:
            stage_rows.append(Stage(
                id=str(stage["id"]), status=str(stage.get("status", "pending")),
                started_at=_stage_datetime(stage.get("started_at")),
                finished_at=_stage_datetime(stage.get("finished_at")),
                duration_ms=(int(stage["duration_ms"]) if stage.get("duration_ms") is not None else None),
                detail=str(stage.get("detail", "")),
            ))
    final_status = AuditStatus(status) if status is not None else (AuditStatus.PARTIAL if score.incomplete else AuditStatus.COMPLETE)
    if score.incomplete and final_status in {AuditStatus.COMPLETE, AuditStatus.RUNNING}:
        final_status = AuditStatus.PARTIAL
    if any(stage.status == "failed" for stage in stage_rows) and final_status is AuditStatus.COMPLETE:
        final_status = AuditStatus.PARTIAL
    if any(stage.status in {"pending", "running"} for stage in stage_rows) and final_status is AuditStatus.COMPLETE:
        final_status = AuditStatus.PARTIAL
    verdict = _verdict(score)
    if final_status in {AuditStatus.PARTIAL, AuditStatus.FAILED} and score.score == 0:
        verdict = "incomplete"
    summary = (
        f"{len(ordered_findings)} finding(s); deterministic risk score {score.score}/100 ({score.level.value}). "
        + ("Coverage is incomplete; absence of findings is not a clean result." if score.incomplete else "Static checks covered all imported text files.")
    )
    return AuditReport(
        schema_version="1", audit_id=audit_id, skill_id=skill_id,
        content_sha256=parsed.content_sha256, started_at=start, finished_at=finish,
        status=final_status, risk_score=score.score, risk_level=score.level,
        score_version=score.version, verdict=verdict, coverage=parsed.coverage,
        stages=tuple(stage_rows), findings=ordered_findings, summary=summary,
        dynamic=dict(dynamic or {"requested": False, "consented": False, "executed": False, "events": [], "collector_status": "not_requested"}),
        llm=dict(llm or {"requested": False, "status": "not_requested", "model": None, "summary": None}),
        created_at=now,
    )
