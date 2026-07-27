"""各 Agent 的安装目标、技能目录适配表和外部技能发现。"""
import hashlib
import os
from collections import deque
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
MAX_DISCOVERY_TOTAL_ENTRIES = 200_000
MAX_DISCOVERY_DEPTH = 32


@dataclass(frozen=True)
class DiscoveryRoot:
    path: Path
    source_type: str = "external"
    glob: bool = False


@dataclass
class DiscoveryScan:
    files: list[Path]
    directories: list[Path]
    scanned_entries: int
    truncated: bool
    errors: list[dict[str, str]]
    subtrees: list[dict[str, Any]]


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


def _scan_directory(
    root: Path,
    budget: int,
    *,
    recurse: bool = True,
    prioritize_root_skill: bool = False,
    limit_reason: str | None = None,
) -> DiscoveryScan:
    found: list[Path] = []
    directories: list[Path] = []
    errors: list[dict[str, str]] = []
    pending = deque([(root, 0)])
    visited = 0
    truncated = False
    prioritized_skill = False
    if prioritize_root_skill and budget > 0:
        try:
            skill_path = root / "SKILL.md"
            prioritized_skill = skill_path.is_file() and not skill_path.is_symlink()
        except OSError as exc:
            errors.append({"path": str(root / "SKILL.md"), "reason": str(exc)})
        if prioritized_skill:
            found.append(root / "SKILL.md")
            visited += 1

    while pending and visited < budget:
        current, depth = pending.popleft()
        try:
            entries = os.scandir(current)
        except OSError as exc:
            errors.append({"path": str(current), "reason": str(exc)})
            continue
        with entries:
            while True:
                try:
                    entry = next(entries)
                except StopIteration:
                    break
                except OSError as exc:
                    errors.append({"path": str(current), "reason": str(exc)})
                    break
                if current == root and prioritized_skill and entry.name == "SKILL.md":
                    continue
                if visited >= budget:
                    truncated = True
                    errors.append(
                        {
                            "path": str(root),
                            "reason": limit_reason or f"扫描条目超过 {budget}，已截断",
                        }
                    )
                    break
                visited += 1
                try:
                    if entry.is_file(follow_symlinks=False) and entry.name == "SKILL.md":
                        found.append(Path(entry.path))
                    elif (
                        entry.is_dir(follow_symlinks=False)
                        and not entry.is_symlink()
                    ):
                        directory = Path(entry.path)
                        directories.append(directory)
                        if recurse:
                            if depth < MAX_DISCOVERY_DEPTH:
                                pending.append((directory, depth + 1))
                            else:
                                truncated = True
                                errors.append(
                                    {
                                        "path": str(directory),
                                        "reason": f"扫描深度超过 {MAX_DISCOVERY_DEPTH}，已截断",
                                    }
                                )
                except OSError as exc:
                    errors.append({"path": str(entry.path), "reason": str(exc)})
        if truncated:
            break

    if pending and visited >= budget:
        truncated = True
        errors.append(
            {
                "path": str(root),
                "reason": limit_reason or f"扫描条目超过 {budget}，已截断",
            }
        )
    return DiscoveryScan(found, directories, visited, truncated, errors, [])


def _iter_skill_files(root: Path) -> DiscoveryScan:
    """为每个顶层子树保留独立预算，并设置宽松的 root 总量上限。"""
    global_limit_reason = (
        f"整个发现目录总量超过 {MAX_DISCOVERY_TOTAL_ENTRIES}，已截断"
    )
    subtree_limit_reason = (
        f"技能目录内容超过 {MAX_DISCOVERY_ENTRIES}，该技能子树已截断"
    )
    root_scan = _scan_directory(
        root,
        MAX_DISCOVERY_TOTAL_ENTRIES,
        recurse=False,
        limit_reason=global_limit_reason,
    )
    files = list(root_scan.files)
    errors = list(root_scan.errors)
    scanned_entries = root_scan.scanned_entries
    truncated = root_scan.truncated
    subtrees: list[dict[str, Any]] = []

    top_level_dirs = sorted(root_scan.directories, key=lambda path: str(path))
    for directory in top_level_dirs:
        remaining_total = MAX_DISCOVERY_TOTAL_ENTRIES - scanned_entries
        if remaining_total <= 0:
            subtree_scan = DiscoveryScan(
                [],
                [],
                0,
                True,
                [{"path": str(root), "reason": global_limit_reason}],
                [],
            )
            truncated = True
        else:
            subtree_budget = min(MAX_DISCOVERY_ENTRIES, remaining_total)
            limit_reason = (
                subtree_limit_reason
                if subtree_budget == MAX_DISCOVERY_ENTRIES
                else global_limit_reason
            )
            subtree_scan = _scan_directory(
                directory,
                subtree_budget,
                prioritize_root_skill=True,
                limit_reason=limit_reason,
            )
            scanned_entries += subtree_scan.scanned_entries
            truncated = truncated or subtree_scan.truncated
        files.extend(subtree_scan.files)
        errors.extend(subtree_scan.errors)
        subtrees.append(
            {
                "path": str(directory),
                "scanned_entries": subtree_scan.scanned_entries,
                "discovered_files": len(subtree_scan.files),
                "truncated": subtree_scan.truncated,
                "errors": subtree_scan.errors,
            }
        )
        if scanned_entries >= MAX_DISCOVERY_TOTAL_ENTRIES:
            truncated = True
            errors.append({"path": str(root), "reason": global_limit_reason})
            break

    return DiscoveryScan(files, [], scanned_entries, truncated, errors, subtrees)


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
        discovery_diagnostics = []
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
                        scan = _iter_skill_files(path)
                    except OSError as exc:
                        scan = DiscoveryScan(
                            files=[],
                            directories=[],
                            scanned_entries=0,
                            truncated=False,
                            errors=[{"path": str(path), "reason": str(exc)}],
                            subtrees=[],
                        )
                    scan_errors.extend(
                        f"{error['path']}: {error['reason']}" for error in scan.errors
                    )
                    nodes = _build_discovery_nodes(
                        scan.files,
                        scope=scope,
                        source_type=spec.source_type,
                        source_root=path,
                    )
                    for node in nodes:
                        discovery_nodes.setdefault(node["node_id"], node)
                    discovery_diagnostics.append(
                        {
                            "scope": scope,
                            "source_type": spec.source_type,
                            "source_root": str(path),
                            "scanned_entries": scan.scanned_entries,
                            "discovered_files": len(scan.files),
                            "discovered_nodes": len(nodes),
                            "truncated": scan.truncated,
                            "errors": scan.errors,
                            "subtrees": scan.subtrees,
                        }
                    )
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
                "discovery_diagnostics": discovery_diagnostics,
            }
        )
    return result
