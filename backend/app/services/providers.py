"""各 Agent 的技能目录适配表和已安装技能发现。"""
from pathlib import Path
from typing import Any

PROVIDERS = {
    "claude-code": {"user": [Path.home() / ".claude/skills"], "project": [".claude/skills"]},
    "codex": {"user": [Path.home() / ".agents/skills", Path.home() / ".codex/skills"], "project": [".agents/skills"]},
    "antigravity": {"user": [Path.home() / ".gemini/config/skills", Path.home() / ".gemini/antigravity/skills"], "project": [".agents/skills"]},
    "cursor": {"user": [Path.home() / ".cursor/skills", Path.home() / ".agents/skills"], "project": [".cursor/skills", ".agents/skills"]},
    "windsurf": {"user": [Path.home() / ".codeium/windsurf/skills", Path.home() / ".agents/skills"], "project": [".windsurf/skills", ".agents/skills"]},
}


def provider_paths(provider: str, scope: str, project_path: str | None = None) -> list[Path]:
    """返回 provider/scope 的候选路径，第一项作为安装目标。"""
    if provider not in PROVIDERS or scope not in ("user", "project"):
        raise ValueError("不支持的 provider 或 scope")
    paths = PROVIDERS[provider][scope]
    if scope == "project":
        root = Path(project_path or ".").expanduser().resolve()
        return [root / p for p in paths]
    return [Path(p).expanduser() for p in paths]


def discover_providers() -> list[dict[str, Any]]:
    result = []
    for name in PROVIDERS:
        detected = []
        skills = []
        for scope in ("user", "project"):
            for path in provider_paths(name, scope):
                if path.exists():
                    detected.append({"scope": scope, "path": str(path)})
                    skills.extend(str(p.parent) for p in path.rglob("SKILL.md"))
        result.append({"provider": name, "paths": detected, "skills": sorted(set(skills))})
    return result
