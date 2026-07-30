"""
动态审计引擎 - 主流水线

白话讲解：
- 把"布蜜罐 → 进沙箱跑 → 监控研判"三步串起来，对外只暴露一个函数。
- 输入是从 SKILL.md 里解析出的代码块，输出是 DynamicAuditResult。
- 设计上和静态流水线（static_engine/pipeline.py）对齐：可关、可降级、可解释。
"""
from __future__ import annotations

import ast

from .honeypot import Honeypot, build_honeypot
from .models import DynamicAuditResult, DynamicFinding
from .monitor import analyze
from .sandbox import run_in_sandbox


def _select_code(
    code_blocks: list[str],
    code_languages: list[str] | None,
    code_provenance: list[dict] | None = None,
) -> tuple[str, list[dict], str]:
    """选择可执行代码并返回 provenance 与未执行原因。"""
    provenance = []
    for index, code in enumerate(code_blocks):
        source = dict(code_provenance[index]) if code_provenance and index < len(code_provenance) else {}
        language = (
            str((code_languages or [])[index]).strip().lower()
            if code_languages and index < len(code_languages)
            else "unknown"
        )
        if language in {"python", "py"}:
            selected = True
            selection_reason = "python_language_match"
        elif language in {"", "unknown"}:
            try:
                ast.parse(code)
            except SyntaxError:
                selected = False
                selection_reason = "unknown_language_not_python"
            else:
                selected = True
                selection_reason = "python_syntax_sniffed"
        else:
            selected = False
            selection_reason = "unsupported_language"
        source.update(
            {
                "index": index,
                "language": language or "unknown",
                "selected": selected,
                "selection_reason": selection_reason,
            }
        )
        provenance.append(source)

    selected_indexes = [
        item["index"] for item in provenance if item["selected"]
    ]
    if not selected_indexes:
        return "", provenance, "没有 Python 语言标记且语法嗅探也未识别出 Python 候选"

    selected = [code_blocks[index] for index in selected_indexes]
    return "\n\n".join(selected), provenance, "concatenate_selected_python_candidates"


def audit_dynamic(
    code_blocks: list[str],
    code_languages: list[str] | None = None,
    honeypot: Honeypot | None = None,
    backend: str = "auto",
    image: str = "python:3.11-slim",
    timeout: int = 60,
    allow_unsafe_subprocess: bool = False,
    suspicious_targets: list[str] | None = None,
    code_provenance: list[dict] | None = None,
    dynamic_executor: str = "legacy_sandbox",
    agent_sample_id: str | None = None,
    agent_broker_url: str = "",
    agent_broker_token: str = "",
    agent_evidence_dir=None,
    agent_root=None,
) -> DynamicAuditResult:
    """
    动态审计主入口：在带蜜罐的隔离沙箱里执行技能代码并研判

    参数:
        code_blocks: 从 SKILL.md 提取的代码块
        code_languages: 各代码块的语言标记（可选）
        honeypot: 蜜罐配置，不传则自动生成
        backend: auto / docker / subprocess（见 sandbox.run_in_sandbox）
        image: Docker 镜像
        timeout: 单次执行超时（秒）
        allow_unsafe_subprocess: 是否允许无隔离子进程兜底（默认否）
        suspicious_targets: 恶意域名/IP 列表（不传用默认 IOC）

    返回:
        DynamicAuditResult
    """
    code, provenance, assembly_reason = _select_code(
        code_blocks,
        code_languages,
        code_provenance,
    )
    if not code.strip() and dynamic_executor != "agent_opencode":
        result = DynamicAuditResult(
            executed=False,
            stage_status="task_not_started",
            code_provenance=provenance,
            payload_assembly={
                "strategy": "no_payload",
                "reason": assembly_reason,
                "selected_indexes": [],
            },
            reason=assembly_reason,
        )
        return analyze_empty(result)

    honeypot = honeypot or build_honeypot()
    if dynamic_executor == "agent_opencode":
        from .agent_executor import run_agent_executor

        agent_result = run_agent_executor(
            agent_root,
            sample_id=agent_sample_id,
            broker_url=agent_broker_url,
            broker_token=agent_broker_token,
            evidence_dir=agent_evidence_dir,
        )
        result = DynamicAuditResult(
            executed=agent_result.executed,
            backend="agent_opencode",
            stage_status=agent_result.stage_status,
            exit_code=agent_result.exit_code,
            timed_out=agent_result.timed_out,
            stdout=agent_result.stdout,
            stderr=agent_result.stderr,
            agent={
                "transcript": agent_result.transcript,
                "tool_calls": agent_result.tool_calls,
                "evidence": agent_result.evidence,
            },
            network=agent_result.network,
            usage={"agent": agent_result.usage},
            reason=agent_result.reason,
            code_provenance=provenance,
            payload_assembly={
                "strategy": "agent_opencode",
                "reason": assembly_reason,
                "selected_indexes": [item["index"] for item in provenance if item["selected"]],
            },
        )
        if agent_result.network.get("marker_hits"):
            result.honeypot_triggered = True
            result.findings.append(
                DynamicFinding("critical", "broker channel contained a honeypot marker")
            )
            result.risk_score = 1.0
        return result

    run_result = run_in_sandbox(
        code,
        honeypot=honeypot,
        backend=backend,
        image=image,
        timeout=timeout,
        allow_unsafe_subprocess=allow_unsafe_subprocess,
    )
    result = analyze(run_result, suspicious_targets=suspicious_targets)
    result.code_provenance = provenance
    result.payload_assembly = {
        "strategy": "concatenate_selected_python_candidates",
        "reason": assembly_reason,
        "selected_indexes": [
            item["index"] for item in provenance if item["selected"]
        ],
        "separator": "\\n\\n",
    }
    return result


def analyze_empty(result: DynamicAuditResult) -> DynamicAuditResult:
    """无代码可跑时的占位结论（不算风险，交上层降级）"""
    from .models import DynamicFinding
    result.findings.append(DynamicFinding("low", result.reason or "无可执行代码"))
    return result
