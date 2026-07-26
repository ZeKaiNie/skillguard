"""各 Agent 的安装目标、技能目录适配表和外部技能发现。"""
import hashlib
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROVIDERS = {
    "claude-code": {"user": [Path.home() / ".claude/skills"], "project": [".claude/skills"]},
    "codex": {
        "user": [Path.home() / ".agents/skills", Path.home() / ".codex/skills"],
        "project": [".agents/skills"],
    },
    "antigravity": {
        "user": [
            Path.home() / ".gemini/config/skills",
            Path.home() / ".gemini/antigravity/skills",
        ],
        "project": [".agents/skills"],
    },
    "cursor": {
        "user": [Path.home() / ".cursor/skills", Path.home() / ".agents/skills"],
        "project": [".cursor/skills", ".agents/skills"],
    },
    "windsurf": {
        "user": [
            Path.home() / ".codeium/windsurf/skills",
            Path.home() / ".agents/skills",
        ],
        "project": [".windsurf/skills", ".agents/skills"],
    },
}

MAX_DISCOVERY_ENTRIES = 10_000
MAX_DISCOVERY_DEPTH = 32


@dataclass(frozen=True)
class DiscoveryRoot:
    path: Path
    source_type: str = "external"
    glob: bool = False


DISCOVERY_ROOTS = {
    "claude-code": {
        "user": [DiscoveryRoot(Path.home() / ".claude/skills")],
        "project": [DiscoveryRoot(Path(".claude/skills"))],
    },
    "codex": {
        "user": [
            DiscoveryRoot(Path.home() / ".agents/skills"),
            DiscoveryRoot(Path.home() / ".codex/skills"),
        ],
        "project": [DiscoveryRoot(Path(".agents/skills"))],
    },
    "antigravity": {
        "user": [
            DiscoveryRoot(Path.home() / ".gemini/config/skills"),
            DiscoveryRoot(Path.home() / ".gemini/antigravity/skills"),
            DiscoveryRoot(
                Path.home() / ".gemini/config/plugins/*/skills",
                source_type="plugin",
                glob=True,
            ),
            DiscoveryRoot(
                Path.home() / ".gemini/antigravity/builtin/skills",
                source_type="builtin",
            ),
        ],
        "project": [DiscoveryRoot(Path(".agents/skills"))],
    },
    "cursor": {
        "user": [
            DiscoveryRoot(Path.home() / ".cursor/skills"),
            DiscoveryRoot(Path.home() / ".agents/skills"),
        ],
        "project": [
            DiscoveryRoot(Path(".cursor/skills")),
            DiscoveryRoot(Path(".agents/skills")),
        ],
    },
    "windsurf": {
        "user": [
            DiscoveryRoot(Path.home() / ".codeium/windsurf/skills"),
            DiscoveryRoot(Path.home() / ".agents/skills"),
        ],
        "project": [
            DiscoveryRoot(Path(".windsurf/skills")),
            DiscoveryRoot(Path(".agents/skills")),
        ],
    },
}


def provider_paths(provider: str, scope: str, project_path: str | None = None) -> list[Path]:
    """返回 provider/scope 的安装候选路径，第一项作为默认安装目标。"""
    if provider not in PROVIDERS or scope not in ("user", "project"):
        raise ValueError("不支持的 provider 或 scope")
    paths = PROVIDERS[provider][scope]
    if scope == "project":
        root = Path(project_path or ".").expanduser().resolve()
        return [root / p for p in paths]
    return [Path(p).expanduser() for p in paths]


def _discovery_roots(
    provider: str, scope: str, project_path: str | None = None
) -> Iterator[DiscoveryRoot]:
    root = Path(project_path or ".").expanduser().resolve() if scope == "project" else None
    for spec in DISCOVERY_ROOTS[provider][scope]:
        if root is None:
            yield DiscoveryRoot(spec.path.expanduser(), spec.source_type, spec.glob)
        else:
            yield DiscoveryRoot(root / spec.path, spec.source_type, spec.glob)


def _expand_root(spec: DiscoveryRoot) -> tuple[list[Path], list[str]]:
    if not spec.glob:
        return [spec.path], []
    try:
        parts = spec.path.parts
        wildcard_index = next(index for index, part in enumerate(parts) if "*" in part)
        base = Path(*parts[:wildcard_index])
        pattern = "/".join(parts[wildcard_index:])
        return list(base.glob(pattern)), []
    except (OSError, StopIteration) as exc:
        return [], [f"{spec.path}: {exc}"]


def _iter_skill_files(root: Path) -> tuple[list[Path], list[str]]:
    found: list[Path] = []
    errors: list[str] = []
    pending = [(root, 0)]
    visited = 0
    while pending and visited < MAX_DISCOVERY_ENTRIES:
        current, depth = pending.pop()
        try:
            entries = os.scandir(current)
        except OSError as exc:
            errors.append(f"{current}: {exc}")
            continue
        with entries:
            for entry in entries:
                if visited >= MAX_DISCOVERY_ENTRIES:
                    errors.append(f"{root}: 扫描条目超过 {MAX_DISCOVERY_ENTRIES}，已截断")
                    pending.clear()
                    break
                visited += 1
                try:
                    if entry.is_file(follow_symlinks=False) and entry.name == "SKILL.md":
                        found.append(Path(entry.path))
                    elif (
                        depth < MAX_DISCOVERY_DEPTH
                        and entry.is_dir(follow_symlinks=False)
                        and not entry.is_symlink()
                    ):
                        pending.append((Path(entry.path), depth + 1))
                except OSError as exc:
                    errors.append(f"{entry.path}: {exc}")
    if pending:
        errors.append(f"{root}: 扫描深度超过 {MAX_DISCOVERY_DEPTH}，已截断")
    return found, errors


def _discovery_node_id(path: Path) -> str:
    """根据物理路径生成跨 provider 稳定的发现节点身份。"""
    try:
        identity = str(path.resolve(strict=False))
    except OSError:
        identity = str(path.absolute())
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]


def _discovery_root_id(path: Path, source_type: str) -> str:
    """标识一个 discovery root，父子关系只在同一 root 内推断。"""
    try:
        identity = str(path.resolve(strict=False))
    except OSError:
        identity = str(path.absolute())
    return hashlib.sha256(f"{source_type}\0{identity}".encode()).hexdigest()[:24]


def _build_discovery_nodes(
    skill_files: list[Path],
    *,
    scope: str,
    source_type: str,
    source_root: Path,
) -> list[dict[str, Any]]:
    """把同一 discovery root 下的 SKILL.md 构建为带父子关系的节点。"""
    root_id = _discovery_root_id(source_root, source_type)
    skill_dirs = sorted({path.parent for path in skill_files}, key=lambda path: str(path))
    nodes: list[dict[str, Any]] = []
    for skill_dir in skill_dirs:
        try:
            relative_path = skill_dir.relative_to(source_root).as_posix()
        except ValueError:
            # 防御异常路径，仍保留节点但不猜测层级。
            relative_path = skill_dir.name
        ancestors = [
            candidate
            for candidate in skill_dirs
            if candidate != skill_dir and candidate in skill_dir.parents
        ]
        parent_dir = max(ancestors, key=lambda path: len(path.parts), default=None)
        depth = len(ancestors)
        nodes.append(
            {
                "node_id": _discovery_node_id(skill_dir),
                "name": skill_dir.name,
                "path": str(skill_dir),
                "skill_file": str(skill_dir / "SKILL.md"),
                "scope": scope,
                "source_type": source_type,
                "source_root": str(source_root),
                "discovery_root_id": root_id,
                "relative_path": relative_path,
                "depth": depth,
                "parent_node_id": _discovery_node_id(parent_dir) if parent_dir else None,
            }
        )
    return nodes


def discover_providers() -> list[dict[str, Any]]:
    result = []
    for name in PROVIDERS:
        detected = []
        discovered = []
        discovery_nodes: dict[str, dict[str, Any]] = {}
        scan_errors = []
        for scope in ("user", "project"):
            for spec in _discovery_roots(name, scope):
                roots, errors = _expand_root(spec)
                scan_errors.extend(errors)
                for path in roots:
                    try:
                        exists = path.exists()
                    except OSError as exc:
                        scan_errors.append(f"{path}: {exc}")
                        continue
                    if not exists:
                        continue
                    detected.append(
                        {
                            "scope": scope,
                            "path": str(path),
                            "source_type": spec.source_type,
                        }
                    )
                    try:
                        files, errors = _iter_skill_files(path)
                    except OSError as exc:
                        files, errors = [], [f"{path}: {exc}"]
                    scan_errors.extend(errors)
                    for node in _build_discovery_nodes(
                        files,
                        scope=scope,
                        source_type=spec.source_type,
                        source_root=path,
                    ):
                        discovery_nodes.setdefault(node["node_id"], node)
        discovered = sorted(discovery_nodes.values(), key=lambda item: item["path"])
        install_targets = []
        for scope in ("user", "project"):
            for index, path in enumerate(provider_paths(name, scope)):
                install_targets.append(
                    {
                        "scope": scope,
                        "path": str(path),
                        "default": index == 0,
                    }
                )
        unique_discovered = {item["path"]: item for item in discovered}
        result.append(
            {
                "provider": name,
                "paths": detected,
                "skills": sorted(unique_discovered),
                "discovered_skills": sorted(
                    unique_discovered.values(), key=lambda item: item["path"]
                ),
                "discovery_nodes": discovered,
                "install_targets": install_targets,
                "scan_errors": scan_errors,
            }
        )
    return result
