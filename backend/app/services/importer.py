"""技能导入：支持本地路径、GitHub 仓库/tree 子目录和 raw SKILL.md。"""
import hashlib
import re
import shutil
import subprocess
import tempfile
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from ..core.config import ensure_library
from .audit_service import audit_directory
from .content_fingerprint import compute_skill_fingerprints


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_skill_dirs(root: Path) -> list[Path]:
    return sorted({p.parent for p in root.rglob("SKILL.md")})


def parse_github_url(url: str) -> dict[str, str | None]:
    """解析 github.com/owner/repo、tree/... 和 raw.githubusercontent.com URL。"""
    parsed = urlparse(url)
    if parsed.netloc == "raw.githubusercontent.com":
        bits = parsed.path.strip("/").split("/")
        return {"owner": bits[0], "repo": bits[1], "branch": bits[2], "subdir": "/".join(bits[3:-1])}
    bits = parsed.path.strip("/").split("/")
    if len(bits) < 2 or parsed.netloc not in ("github.com", "www.github.com"):
        raise ValueError("不是支持的 GitHub URL")
    result: dict[str, str | None] = {"owner": bits[0], "repo": bits[1], "branch": None, "subdir": None}
    if len(bits) >= 4 and bits[2] in ("tree", "blob"):
        result["branch"] = bits[3]
        result["subdir"] = "/".join(bits[4:-1] if bits[2] == "blob" else bits[4:])
    return result


def _safe_name(path: Path) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "-", path.name).strip("-") or "skill"


def import_local(path: str, source_url: str = "") -> list[dict]:
    source = Path(path).expanduser().resolve()
    if source.is_file() and source.name == "SKILL.md":
        source = source.parent
    if not source.exists() or not list(source.rglob("SKILL.md")):
        raise ValueError("路径中没有发现 SKILL.md")
    return _copy_skills(source, source_url)


def import_github(url: str) -> list[dict]:
    info = parse_github_url(url)
    if urlparse(url).netloc == "raw.githubusercontent.com":
        with tempfile.TemporaryDirectory(prefix="skillguard-") as temp:
            skill_dir = Path(temp) / str(info["repo"])
            skill_dir.mkdir()
            (skill_dir / "SKILL.md").write_bytes(urllib.request.urlopen(url, timeout=30).read())
            return _copy_skills(skill_dir, url)
    with tempfile.TemporaryDirectory(prefix="skillguard-") as temp:
        root = Path(temp) / str(info["repo"])
        clone_url = f"https://github.com/{info['owner']}/{info['repo']}.git"
        command = ["git", "clone", "--depth", "1"]
        if info["branch"]:
            command.extend(["--branch", str(info["branch"])])
        command.extend([clone_url, str(root)])
        subprocess.run(command, check=True, capture_output=True, text=True)
        selected = root / str(info["subdir"]) if info["subdir"] else root
        result = _copy_skills(selected, url)
        try:
            sha = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
        except subprocess.CalledProcessError:
            sha = ""
        for item in result:
            item["commit_sha"] = sha
        return result


def _copy_skills(root: Path, source_url: str) -> list[dict]:
    library = ensure_library()
    identity = source_url or str(root.resolve())
    group_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
    target_root = library / f"{_safe_name(root)}-{group_id[:8]}"
    if target_root.exists():
        shutil.rmtree(target_root)
    shutil.copytree(root, target_root)

    source_skill_dirs = find_skill_dirs(root)
    copied_skill_dirs = [target_root / path.relative_to(root) for path in source_skill_dirs]
    fingerprints = compute_skill_fingerprints(target_root)
    result = []
    for source_skill_dir, skill_dir in zip(source_skill_dirs, copied_skill_dirs):
        relative_path = skill_dir.relative_to(target_root).as_posix()
        descendants = {
            candidate
            for candidate in copied_skill_dirs
            if candidate != skill_dir and skill_dir in candidate.parents
        }
        fingerprint = fingerprints[relative_path]
        tree_fingerprint = fingerprint["tree"]
        node_fingerprint = fingerprint["node"]
        parent_candidates = [
            candidate
            for candidate in copied_skill_dirs
            if candidate != skill_dir and candidate in skill_dir.parents
        ]
        parent = max(parent_candidates, key=lambda path: len(path.parts), default=None)
        audit = audit_directory(skill_dir, exclude_dirs=descendants)
        audit["content_hash"] = tree_fingerprint["content_hash"]
        audit["content_fingerprint"] = {
            "skill_md": tree_fingerprint["skill_md_hash"],
            "files": tree_fingerprint["file_hashes"],
            "tree": tree_fingerprint["tree_hash"],
        }
        audit["node_content_fingerprint"] = {
            "skill_md": node_fingerprint["skill_md_hash"],
            "files": node_fingerprint["file_hashes"],
            "tree": node_fingerprint["tree_hash"],
        }
        audit["tree_content_fingerprint"] = audit["content_fingerprint"]
        result.append(
            {
                "name": source_skill_dir.name,
                "description": "",
                "local_path": str(skill_dir),
                "relative_path": relative_path,
                "parent_relative_path": (
                    parent.relative_to(target_root).as_posix() if parent else None
                ),
                "depth": len(parent_candidates),
                "import_group_id": group_id,
                "legacy_flattened": False,
                "content_hash": tree_fingerprint["content_hash"],
                "skill_md_hash": tree_fingerprint["skill_md_hash"],
                "file_hashes": tree_fingerprint["file_hashes"],
                "node_content_hash": node_fingerprint["content_hash"],
                "node_skill_md_hash": node_fingerprint["skill_md_hash"],
                "node_file_hashes": node_fingerprint["file_hashes"],
                "tree_content_hash": tree_fingerprint["content_hash"],
                "tree_file_hashes": tree_fingerprint["file_hashes"],
                "source_url": source_url,
                "audit": audit,
            }
        )
    return result
