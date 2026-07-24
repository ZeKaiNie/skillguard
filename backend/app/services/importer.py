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
from .content_fingerprint import compute_content_fingerprint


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
    result = []
    for skill_dir in find_skill_dirs(root):
        target = library / _safe_name(skill_dir)
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(skill_dir, target)
        fingerprint = compute_content_fingerprint(target)
        audit = audit_directory(target)
        audit["content_hash"] = fingerprint["content_hash"]
        audit["content_fingerprint"] = {
            "skill_md": fingerprint["skill_md_hash"],
            "files": fingerprint["file_hashes"],
            "tree": fingerprint["tree_hash"],
        }
        result.append(
            {
                "name": target.name,
                "description": "",
                "local_path": str(target),
                "content_hash": fingerprint["content_hash"],
                "skill_md_hash": fingerprint["skill_md_hash"],
                "file_hashes": fingerprint["file_hashes"],
                "source_url": source_url,
                "audit": audit,
            }
        )
    return result
