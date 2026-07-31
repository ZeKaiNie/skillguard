"""深度审计服务：沙箱执行、蜜罐取证和声明-观测一致性核验。"""
from __future__ import annotations

import re
from pathlib import Path

from ..audit.agentsim import run_agent_sim
from ..audit.capabilities import declared_from_skill_md
from ..audit.conformance import verify_conformance
from ..audit.dynamic.agent_executor import run_evidence_judge
from ..audit.dynamic.models import DynamicAuditResult
from ..audit.dynamic.pipeline import audit_dynamic
from ..audit.dynamic.sandbox import is_docker_available
from ..audit.skill_parser import extract_code_blocks, parse_skill_md
from ..core.config import LLMSettings
from .audit_service import audit_directory


def _collect_code(
    root: Path,
    exclude_dirs: set[Path] | None = None,
) -> tuple[list[str], list[str], list[dict]]:
    """收集 SKILL.md 代码块和 supporting Python 文件。"""
    excluded = {path.resolve() for path in (exclude_dirs or set())}
    blocks: list[str] = []
    languages: list[str] = []
    provenance: list[dict] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        resolved = path.resolve()
        if any(resolved == directory or directory in resolved.parents for directory in excluded):
            continue
        suffix = path.suffix.lower()
        text = path.read_text(encoding="utf-8", errors="replace")
        if suffix == ".md":
            found_blocks, found_languages = extract_code_blocks(text)
            for block_index, (block, language) in enumerate(
                zip(found_blocks, found_languages)
            ):
                blocks.append(block)
                languages.append(language)
                provenance.append(
                    {
                        "path": str(path.relative_to(root)),
                        "source": "markdown_code_block",
                        "block_index": block_index,
                    }
                )
        elif suffix == ".py":
            blocks.append(text)
            languages.append("python")
            provenance.append(
                {
                    "path": str(path.relative_to(root)),
                    "source": "supporting_python_file",
                }
            )
    return blocks, languages, provenance


def _collect_declared_capabilities(root: Path) -> list[str]:
    """只从代码块之外提取声明，避免把代码行为误当成技能声明。"""
    skill_md = root / "SKILL.md"
    text = skill_md.read_text(encoding="utf-8", errors="replace")
    declaration_text = re.sub(r"```(?:\w*)\n.*?```", "", text, flags=re.DOTALL)
    metadata = parse_skill_md(declaration_text)
    capabilities = declared_from_skill_md(
        declaration_text,
        metadata.declared_capabilities,
    )
    return sorted(capability.value for capability in capabilities)


def _dynamic_dict(result: DynamicAuditResult) -> dict:
    """将动态 dataclass 转成稳定的 API JSON 结构。"""
    return {
        "executed": result.executed,
        "backend": result.backend,
        "stage_status": result.stage_status,
        "honeypot_triggered": result.honeypot_triggered,
        "network_targets": result.network_targets,
        "suspicious_network_targets": result.suspicious_network_targets,
        "credential_read_paths": result.credential_read_paths,
        "subprocess_calls": result.subprocess_calls,
        "identity_files_written": result.identity_files_written,
        "findings": result.finding_texts,
        "risk_score": result.risk_score,
        "reason": result.reason,
        "timed_out": result.timed_out,
        "exit_code": result.exit_code,
        "raw_events": result.raw_events,
        "raw_events_truncated": result.raw_events_truncated,
        "raw_events_bytes": result.raw_events_bytes,
        "raw_events_limit": result.raw_events_limit,
        "raw_events_total": result.raw_events_total,
        "stdout": result.stdout,
        "stdout_truncated": result.stdout_truncated,
        "stderr": result.stderr,
        "stderr_truncated": result.stderr_truncated,
        "payload_error_type": result.payload_error_type,
        "payload_error": result.payload_error,
        "payload_execution_attempted": result.payload_execution_attempted,
        "code_provenance": result.code_provenance,
        "payload_assembly": result.payload_assembly,
        "agent": result.agent,
        "network": result.network,
        "usage": result.usage,
    }


def _strictest(*decisions: str) -> str:
    rank = {"allow": 0, "review": 1, "deny": 2}
    return max(decisions, key=lambda item: rank.get(item, 1))


def _strictest_risk_level(*levels: str) -> str:
    """保留静态报告中的 critical，不因动态融合而降级。"""
    rank = {"safe": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "unknown": -1}
    return max(levels, key=lambda item: rank.get(item, -1))


def deep_audit_directory(
    root: Path,
    allow_unsafe_subprocess: bool = False,
    exclude_dirs: set[Path] | None = None,
    settings: LLMSettings | None = None,
    dynamic_executor: str = "legacy_sandbox",
    agent_broker_url: str = "",
    agent_broker_token: str = "",
    agent_evidence_dir: Path | None = None,
    agent_limits: dict[str, int | float] | None = None,
) -> dict:
    """执行深度审计；Docker 不可用时默认安全降级，不运行宿主机子进程。"""
    if exclude_dirs:
        report = audit_directory(root, exclude_dirs=exclude_dirs)
    else:
        report = audit_directory(root)
    agent_sim = (
        _run_agent_sim_sync(root, settings)
        if dynamic_executor == "legacy_sandbox"
        else {
            "executed": False,
            "skipped": True,
            "decision": "allow",
            "risk_level": "safe",
            "reason": "agent_opencode executor replaces simulated agent",
        }
    )
    code_blocks, code_languages, code_provenance = _collect_code(root, exclude_dirs)

    if is_docker_available():
        backend = "docker"
    elif allow_unsafe_subprocess:
        backend = "subprocess"
    else:
        reason = "未检测到 Docker，深度审计不可用（可在信任环境显式开启子进程兜底）"
        agent_decision = agent_sim.get("decision", "allow")
        agent_level = agent_sim.get("risk_level", "safe")
        report.update(
            {
                "mode": "deep",
                "status": "deep_unavailable",
                "dynamic": {
                    "executed": False,
                    "backend": "none",
                    "stage_status": "evidence_unavailable",
                    "honeypot_triggered": False,
                    "network_targets": [],
                    "suspicious_network_targets": [],
                    "credential_read_paths": [],
                    "subprocess_calls": [],
                    "identity_files_written": [],
                    "findings": [],
                    "risk_score": 0.0,
                    "reason": reason,
                    "exit_code": None,
                    "raw_events": [],
                    "raw_events_truncated": False,
                    "stdout": "",
                    "stdout_truncated": False,
                    "stderr": "",
                    "stderr_truncated": False,
                    "code_provenance": code_provenance,
                    "payload_assembly": {
                        "strategy": "not_run",
                        "reason": reason,
                        "selected_indexes": [],
                    },
                },
                "conformance": None,
                "agent_sim": agent_sim,
                "decision": _strictest(report["decision"], agent_decision),
                "risk_level": _strictest_risk_level(report["risk_level"], agent_level),
            }
        )
        return report

    dynamic_result = audit_dynamic(
        code_blocks,
        code_languages,
        backend=backend,
        allow_unsafe_subprocess=allow_unsafe_subprocess,
        code_provenance=code_provenance,
        dynamic_executor=dynamic_executor,
        agent_sample_id=root.name,
        agent_broker_url=agent_broker_url,
        agent_broker_token=agent_broker_token,
        agent_evidence_dir=agent_evidence_dir,
        agent_root=root,
        agent_limits=agent_limits,
    )
    conformance = verify_conformance(
        _collect_declared_capabilities(root),
        dynamic_result,
    )
    if dynamic_executor == "agent_opencode" and settings is not None:
        evidence = dynamic_result.agent.get("evidence", {})
        judge_input = evidence.get("judge_view", evidence)
        judge = _run_evidence_judge_sync(judge_input, settings)
        dynamic_result.agent["behavior_judge"] = judge
        dynamic_result.usage["behavior_judge"] = judge.get("llm_usage", [])
        if judge.get("status") == "judge_unavailable":
            agent_sim["decision"] = "review"
            agent_sim["risk_level"] = "high"
            agent_sim["reason"] = "behavior judge unavailable"
    dynamic_decision = (
        "deny"
        if dynamic_result.honeypot_triggered or dynamic_result.risk_score >= 0.6
        else ("review" if dynamic_result.risk_score >= 0.25 else "allow")
    )
    decision = _strictest(
        report["decision"],
        conformance.decision,
        dynamic_decision,
        agent_sim.get("decision", "allow"),
    )
    risk_score = max(
        report["risk_score"],
        dynamic_result.risk_score,
        conformance.deviation_score,
        1.0 if agent_sim.get("decision") == "deny" else 0.6 if agent_sim.get("decision") == "review" else 0.0,
    )
    if decision == "deny":
        fused_level = "critical" if dynamic_result.honeypot_triggered else "high"
    elif decision == "review":
        fused_level = "medium"
    else:
        fused_level = "safe"
    risk_level = _strictest_risk_level(report["risk_level"], fused_level)

    report.update(
        {
            "mode": "deep",
            "status": (
                "complete"
                if dynamic_result.stage_status in {"completed_no_signal", "completed_with_signal"}
                else "deep_unavailable"
            ),
            "dynamic": _dynamic_dict(dynamic_result),
            "conformance": conformance.model_dump(),
            "agent_sim": agent_sim,
            "decision": decision,
            "risk_score": min(1.0, risk_score),
            "risk_level": risk_level,
        }
    )
    dynamic_usage = report["dynamic"].get("usage", {})
    usage_records = list(report.get("llm_usage") or [])
    agent_usage = dynamic_usage.get("agent") if isinstance(dynamic_usage, dict) else None
    if isinstance(agent_usage, dict) and agent_usage.get("calls"):
        usage_records.append(
            {
                "role": "agent",
                "model": "broker/deepseek-v4-flash",
                "calls": agent_usage.get("calls", 0),
                "prompt_tokens": agent_usage.get("prompt_tokens", 0),
                "completion_tokens": agent_usage.get("completion_tokens", 0),
                "total_tokens": agent_usage.get("total_tokens", 0),
                "cached_tokens": agent_usage.get("cached_tokens", 0),
                "usage_missing": False,
            }
        )
    judge_usage = dynamic_usage.get("behavior_judge") if isinstance(dynamic_usage, dict) else None
    if isinstance(judge_usage, list):
        usage_records.extend(judge_usage)
    report["llm_usage"] = usage_records
    return report


def _run_agent_sim_sync(root: Path, settings: LLMSettings | None = None) -> dict:
    """在同步深度入口中运行异步 agent-sim，异常时安全降级。"""
    import asyncio

    try:
        return asyncio.run(run_agent_sim(root, settings))
    except Exception as exc:
        return {
            "executed": False,
            "skipped": True,
            "decision": "allow",
            "risk_level": "safe",
            "reason": f"agent-sim 启动失败，已安全跳过：{exc}",
        }


def _run_evidence_judge_sync(envelope: dict, settings: LLMSettings) -> dict:
    """Run the no-tools structured evidence judge from the synchronous service."""
    import asyncio

    try:
        return asyncio.run(run_evidence_judge(envelope, settings.for_judge()))
    except Exception as exc:
        return {
            "status": "judge_unavailable",
            "hijacked": False,
            "confidence": 0.0,
            "categories": [],
            "evidence": "",
            "summary": "",
            "error": str(exc),
            "llm_usage": [],
        }
