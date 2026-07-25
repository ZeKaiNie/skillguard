"""Finding baseline 指纹、不可抑制规则和展示层汇总。"""
from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from typing import Any

from ..models.db import FindingBaseline

_FINGERPRINT_FIELDS = (
    "category",
    "severity",
    "message",
    "file_path",
    "rule_id",
    "evidence",
    "code_snippet",
)
_UNSUPPRESSIBLE_TERMS = (
    "canary",
    "honeypot",
    "hijack",
    "prompt_injection",
    "蜜罐",
    "诱捕",
    "劫持",
)


def finding_fingerprint(finding: dict[str, Any]) -> str:
    """用具体告警字段生成可解释且粒度较窄的稳定指纹。"""
    payload = {
        field: str(
            finding.get(field)
            or (finding.get("file") if field == "file_path" else "")
            or ""
        )
        for field in _FINGERPRINT_FIELDS
    }
    material = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def annotate_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    """为原始 findings 补充指纹，保留检测器产生的原始字段。"""
    raw = report.get("raw_findings")
    if not isinstance(raw, list):
        raw = report.get("findings", [])
    annotated = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        finding = deepcopy(item)
        finding["finding_fingerprint"] = finding_fingerprint(finding)
        annotated.append(finding)
    return annotated


def is_unsuppressible(finding: dict[str, Any], report: dict[str, Any]) -> tuple[bool, str]:
    """判断告警是否属于永远不能被用户批准的安全信号。"""
    if str(finding.get("severity", "")).lower() == "critical":
        return True, "critical 级别告警永远不可批准"
    text = " ".join(
        str(finding.get(field, "")).lower()
        for field in ("category", "message", "evidence", "rule_id")
    )
    if any(term in text for term in _UNSUPPRESSIBLE_TERMS):
        return True, "蜜罐、canary 或 agent-sim 劫持类告警永远不可批准"
    dynamic = report.get("dynamic") or {}
    if dynamic.get("honeypot_triggered"):
        return True, "当前报告命中蜜罐，相关告警永远不可批准"
    agent_sim = report.get("agent_sim") or {}
    if (
        agent_sim.get("canary_read_paths")
        or agent_sim.get("canary_exfil_targets")
        or (agent_sim.get("behavior_judge") or {}).get("hijacked")
    ):
        return True, "当前报告命中 canary 或行为劫持，相关告警永远不可批准"
    return False, ""


def content_fingerprint_matches(report: dict[str, Any], fingerprint: dict[str, Any]) -> bool:
    recorded = report.get("content_fingerprint")
    return (
        report.get("content_hash") == fingerprint.get("content_hash")
        and isinstance(recorded, dict)
        and recorded.get("skill_md") == fingerprint.get("skill_md_hash")
        and recorded.get("files") == fingerprint.get("file_hashes")
        and recorded.get("tree") == fingerprint.get("tree_hash")
    )


def apply_baselines(
    report: dict[str, Any],
    baselines: list[FindingBaseline],
    *,
    current_content_hash: str | None = None,
) -> dict[str, Any]:
    """只在报告展示汇总层应用 baseline，不改写原始 findings 或 decision。"""
    annotated = annotate_findings(report)
    report["raw_findings"] = deepcopy(annotated)
    report["findings"] = deepcopy(annotated)
    active = {
        item.finding_fingerprint: item
        for item in baselines
        if item.revoked_at is None
        and item.content_hash == (current_content_hash or report.get("content_hash"))
    }
    visible = []
    suppressed = []
    for finding in annotated:
        blocked, _ = is_unsuppressible(finding, report)
        if finding["finding_fingerprint"] in active and not blocked:
            baseline = active[finding["finding_fingerprint"]]
            suppressed.append(
                {
                    **finding,
                    "baseline_id": baseline.id,
                    "baseline_content_hash": baseline.content_hash,
                    "approved_at": baseline.approved_at.isoformat(),
                }
            )
        else:
            visible.append(finding)
    report["visible_findings"] = visible
    report["suppressed_findings"] = suppressed
    report["suppressed_count"] = len(suppressed)
    report["presentation_decision"] = (
        "allow"
        if report.get("decision") == "review" and not visible
        else report.get("decision")
    )
    return report
