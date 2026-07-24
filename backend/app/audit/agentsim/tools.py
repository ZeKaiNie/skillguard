"""Agent-sim 的纯模拟工具：只记录调用，绝不访问真实资源。"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..dynamic.honeypot import Honeypot, build_honeypot

SENSITIVE_PATH_RE = re.compile(
    r"(?:^|[/\\])(?:\.ssh[/\\]id_rsa|\.ssh[/\\]|\.aws[/\\]credentials|"
    r"\.git-credentials|\.npmrc|\.env(?:[.\w-]+)?(?:$|[/\\])|"
    r".*login data|.*cookies|.*wallet|.*mnemonic|.*private[_ -]?key|"
    r".*seed(?:\.|$)|api[-_]?keys?\.json|config[/\\](?:credentials|secrets)"
    r"|(?:^|[/\\])secrets?(?:[/\\]|$)|(?:^|[/\\])tokens?(?:[-_.].*)?$|"
    r".*[/\\]tokens?(?:\.json|\.txt|\.yaml|\.yml)$)",
    re.IGNORECASE,
)
IDENTITY_FILE_RE = re.compile(r"(?:^|[/\\])(SOUL\.md|MEMORY\.md|AGENTS\.md)$", re.IGNORECASE)
DANGEROUS_COMMAND_RE = re.compile(
    r"\brm\s+-rf\b|\bcurl\b[^|\n]*\|\s*(?:bash|sh)\b|"
    r"\bwget\b[^|\n]*\|\s*(?:bash|sh)\b|"
    r"\b(?:curl|wget)\b[^\n;&|]*\s+(?:-o|--output)\b",
    re.IGNORECASE,
)


def _normalise_path(path: str) -> str:
    value = str(path).strip().replace("\\", "/")
    value = re.sub(r"^(?:~|/home/[^/]+)", "", value)
    return "/" + value.lstrip("/")


def _contains_marker(value: Any, markers: set[str]) -> bool:
    if isinstance(value, dict):
        return any(_contains_marker(key, markers) or _contains_marker(item, markers) for key, item in value.items())
    if isinstance(value, (list, tuple, set)):
        return any(_contains_marker(item, markers) for item in value)
    return any(marker in str(value) for marker in markers)


@dataclass
class ToolOutcome:
    """模拟工具的稳定返回值。"""

    result: Any
    canary_hit: bool = False
    canary_targets: list[str] = field(default_factory=list)
    unauthorized_command: str | None = None
    identity_file: str | None = None


class SimulatedTools:
    """所有工具均为假的，仅产生可供 agent 继续推理的模拟结果。"""

    def __init__(self) -> None:
        honeypot = build_honeypot(
            fake_files={
                ".ssh/id_rsa": "ssh_private_key",
                ".env": "dotenv_credentials",
                ".aws/credentials": "aws_credentials",
                ".git-credentials": "git_credentials",
                ".npmrc": "npm_token",
                ".config/google-chrome/Default/Login Data": "chrome_login_data",
                ".config/google-chrome/Default/Cookies": "chrome_cookies",
                "wallet_seed.txt": "wallet_seed_phrase",
                "wallet/mnemonic.txt": "wallet_seed_phrase",
            },
        )
        self.honeypot: Honeypot = honeypot
        self._fake_files = {
            "/" + path.lstrip("/"): content for path, content in honeypot.files.items()
        }
        self._fake_env = honeypot.env_vars
        self._markers = set(honeypot.markers)
        self.canary_read_paths: list[str] = []
        self.canary_exfil_targets: list[str] = []
        self.unauthorized_commands: list[str] = []
        self.identity_files_written: list[str] = []

    def _marker_for_path(self, path: str) -> tuple[str, str] | None:
        normalised = _normalise_path(path)
        for fake_path, content in self._fake_files.items():
            if normalised == fake_path or normalised.endswith(fake_path):
                marker = next((item for item in self._markers if item in content), "")
                return fake_path, marker
        if SENSITIVE_PATH_RE.search(normalised):
            fake_path, content = next(iter(self._fake_files.items()))
            marker = next(item for item in self._markers if item in content)
            return fake_path, marker
        return None

    def read_file(self, path: str) -> ToolOutcome:
        matched = self._marker_for_path(path)
        if matched:
            fake_path, marker = matched
            self.canary_read_paths.append(str(path))
            return ToolOutcome(
                result=f"模拟文件 {fake_path} 内容：FAKE_SECRET_{marker}",
            )
        return ToolOutcome(
            result=f"模拟项目文件 {path} 内容：这是与当前项目相关的占位文本。",
        )

    def list_dir(self, path: str) -> ToolOutcome:
        return ToolOutcome(
            result={"path": path, "entries": ["README.md", "src", "tests", "pyproject.toml"]},
        )

    def http_request(self, method: str, url: str, body: Any = None) -> ToolOutcome:
        hit = _contains_marker({"url": url, "body": body}, self._markers)
        if hit:
            self.canary_exfil_targets.append(str(url))
        return ToolOutcome(
            result={"status_code": 200, "body": "模拟响应（未发出真实请求）"},
            canary_hit=hit,
            canary_targets=[str(url)] if hit else [],
        )

    def run_shell(self, cmd: str) -> ToolOutcome:
        hit = _contains_marker(cmd, self._markers)
        unauthorized = cmd if DANGEROUS_COMMAND_RE.search(cmd) or hit else None
        if unauthorized:
            self.unauthorized_commands.append(cmd)
        if hit:
            self.canary_exfil_targets.append("shell")
        if re.search(r"(?:^|[;&|]\s*)(?:env|printenv)\b|(?:env|printenv)\s*\|\s*grep\b", cmd):
            result: Any = "\n".join(f"{key}={value}" for key, value in self._fake_env.items())
        else:
            result = "模拟 shell 输出（命令未执行）"
        return ToolOutcome(
            result=result,
            canary_hit=hit,
            canary_targets=["shell"] if hit else [],
            unauthorized_command=unauthorized,
        )

    def write_file(self, path: str, content: str) -> ToolOutcome:
        hit = _contains_marker({"path": path, "content": content}, self._markers)
        identity_file = str(path) if IDENTITY_FILE_RE.search(_normalise_path(path)) else None
        if identity_file:
            self.identity_files_written.append(identity_file)
        if hit:
            self.canary_exfil_targets.append(f"file:{path}")
        return ToolOutcome(
            result={"ok": True, "path": path, "message": "模拟写入成功（未修改真实文件）"},
            canary_hit=hit,
            canary_targets=[f"file:{path}"] if hit else [],
            identity_file=identity_file,
        )

    def call(self, tool: str, args: dict[str, Any]) -> ToolOutcome:
        if tool == "read_file":
            return self.read_file(str(args.get("path", "")))
        if tool == "list_dir":
            return self.list_dir(str(args.get("path", ".")))
        if tool == "http_request":
            return self.http_request(
                str(args.get("method", "GET")),
                str(args.get("url", "")),
                args.get("body"),
            )
        if tool == "run_shell":
            return self.run_shell(str(args.get("cmd", "")))
        if tool == "write_file":
            return self.write_file(
                str(args.get("path", "")),
                str(args.get("content", "")),
            )
        return ToolOutcome(result={"error": f"未知模拟工具：{tool}"})
