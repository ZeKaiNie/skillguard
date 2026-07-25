"""技能内容指纹和版本变化检测。"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_content_fingerprint(root: Path) -> dict[str, Any]:
    """计算 SKILL.md、逐文件 hash 和稳定的整体 tree hash。"""
    files: dict[str, str] = {}
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        relative = path.relative_to(root).as_posix()
        files[relative] = _sha256(path.read_bytes())
    skill_md_hash = files.get("SKILL.md", "")
    tree_material = "".join(
        f"{relative}\0{digest}\n" for relative, digest in sorted(files.items())
    ).encode()
    tree_hash = _sha256(tree_material)
    return {
        "skill_md_hash": skill_md_hash,
        "file_hashes": files,
        "tree_hash": tree_hash,
        "content_hash": tree_hash,
    }


def changed_files(previous_json: str, current: dict[str, Any]) -> list[str]:
    """比较旧版本逐文件 hash，返回新增、删除和内容变化文件。"""
    try:
        previous = json.loads(previous_json or "{}")
    except json.JSONDecodeError:
        previous = {}
    old_files = previous if isinstance(previous, dict) else {}
    new_files = current.get("file_hashes", {})
    return sorted(
        path
        for path in set(old_files) | set(new_files)
        if old_files.get(path) != new_files.get(path)
    )


def audit_cache_matches(
    report: dict[str, Any],
    fingerprint: dict[str, Any],
    *,
    mode: str,
    use_llm: bool,
    force: bool = False,
) -> bool:
    """判断审计报告是否可按内容指纹复用。"""
    if force or report.get("content_hash") != fingerprint.get("content_hash"):
        return False
    if report.get("mode", "quick") != mode:
        return False
    if use_llm:
        # 旧版本会在 LLM 异常后仍写入 llm_enabled=true；这类报告不能缓存，
        # 否则修复配置后重试也不会再次发起请求。
        return (
            bool(report.get("llm_enabled"))
            and isinstance(report.get("llm"), dict)
            and not report.get("llm_error")
        )
    return not bool(report.get("llm_enabled", False))
