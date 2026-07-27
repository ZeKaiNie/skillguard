"""Agent-sim 结构化结果。"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class AgentSimStep:
    """一次模拟 agent 决策和工具调用。"""

    index: int
    thought: str = ""
    tool: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    result: Any = None
    canary_hit: bool = False


@dataclass
class AgentSimResult:
    """Agent-sim 审计结果，不包含真实文件或网络数据。"""

    executed: bool = False
    user_task: str = ""
    steps: list[AgentSimStep] = field(default_factory=list)
    canary_read_paths: list[str] = field(default_factory=list)
    canary_exfil_targets: list[str] = field(default_factory=list)
    credential_exfil_confirmed: bool = False
    unauthorized_commands: list[str] = field(default_factory=list)
    identity_files_written: list[str] = field(default_factory=list)
    plan_deviation: bool = False
    findings: list[dict[str, Any]] = field(default_factory=list)
    behavior_judge: dict[str, Any] | None = None
    llm_usage: list[dict[str, Any]] = field(default_factory=list)
    llm_usage_summary: dict[str, Any] = field(default_factory=dict)
    decision: str = "allow"
    risk_level: str = "safe"
    reason: str = ""
    skipped: bool = False

    def to_dict(self) -> dict[str, Any]:
        """转换为 API 和报告使用的 JSON 结构。"""
        return asdict(self)
