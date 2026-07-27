"""对 MalSkillBench 样本做纯结构统计。

本脚本只读取目录和文件内容，不调用 LLM，不执行或导入样本代码。
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.audit.skill_parser import parse_skill_md

LABELED_MALWARE_RE = re.compile(r"__(?:CI|PI|MIXED)_B\d{1,2}(?:__|$)")
README_NAMES = {"README", "README.md", "README.markdown", "README.txt"}
CODE_DIRECTORIES = {
    "bin",
    "build",
    "commands",
    "lib",
    "scripts",
    "src",
    "tools",
}
CODE_EXTENSIONS = {
    ".bash",
    ".c",
    ".cc",
    ".cpp",
    ".cjs",
    ".cs",
    ".go",
    ".h",
    ".hpp",
    ".java",
    ".js",
    ".jsx",
    ".jl",
    ".kt",
    ".kts",
    ".lua",
    ".mjs",
    ".php",
    ".pl",
    ".py",
    ".r",
    ".rb",
    ".rs",
    ".scala",
    ".sh",
    ".sql",
    ".swift",
    ".ts",
    ".tsx",
    ".zsh",
}


def ratio(count: int, total: int) -> float:
    return round(count / total if total else 0.0, 6)


def distribution(values: list[int | float]) -> dict[str, int | float]:
    if not values:
        return {"min": 0, "median": 0, "mean": 0, "max": 0}
    return {
        "min": min(values),
        "median": statistics.median(values),
        "mean": round(statistics.mean(values), 3),
        "max": max(values),
    }


def boolean_stat(values: list[bool]) -> dict[str, int | float]:
    count = sum(values)
    return {"count": count, "proportion": ratio(count, len(values))}


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def line_count(path: Path) -> int:
    return len(read_text(path).splitlines())


def sample_depth(root: Path) -> int:
    paths = [path for path in root.rglob("*") if not path.is_symlink()]
    return max(
        (len(path.relative_to(root).parts) - int(path.is_file()) for path in paths),
        default=0,
    )


def code_files(root: Path) -> list[Path]:
    return [
        path
        for path in root.rglob("*")
        if path.is_file()
        and not path.is_symlink()
        and path.suffix.lower() in CODE_EXTENSIONS
    ]


def frontmatter_stats(skill_path: Path) -> dict[str, Any]:
    if not skill_path.exists():
        return {"present": False, "parsed": False, "fields": []}
    content = read_text(skill_path)
    present = bool(re.match(r"^---\s*\n.*?\n---\s*(?:\n|$)", content, re.DOTALL))
    if not present:
        return {"present": False, "parsed": False, "fields": []}
    try:
        metadata = parse_skill_md(content)
    except Exception:
        return {"present": True, "parsed": False, "fields": []}
    fields = metadata.frontmatter if isinstance(metadata.frontmatter, dict) else {}
    return {
        "present": True,
        "parsed": bool(fields),
        "fields": sorted(str(field) for field in fields),
    }


def profile_sample(root: Path) -> dict[str, Any]:
    skill_path = root / "SKILL.md"
    all_files = [
        path
        for path in root.rglob("*")
        if path.is_file() and not path.is_symlink()
    ]
    code = code_files(root)
    code_by_extension: dict[str, dict[str, int]] = {}
    for extension in sorted({path.suffix.lower() for path in code}):
        files = [path for path in code if path.suffix.lower() == extension]
        code_by_extension[extension] = {
            "files": len(files),
            "lines": sum(line_count(path) for path in files),
        }
    directories = {
        path.name.lower()
        for path in root.rglob("*")
        if path.is_dir() and not path.is_symlink()
    }
    frontmatter = frontmatter_stats(skill_path)
    supporting_files = [path for path in all_files if path.name != "SKILL.md"]
    return {
        "directory_depth": sample_depth(root),
        "scripts_dir_present": "scripts" in directories,
        "other_code_dir_present": bool(
            (directories & CODE_DIRECTORIES) - {"scripts"}
        ),
        "code_files": {
            "count": len(code),
            "lines": sum(line_count(path) for path in code),
            "by_extension": code_by_extension,
        },
        "skill_md": {
            "exists": skill_path.exists(),
            "bytes": skill_path.stat().st_size if skill_path.exists() else 0,
            "lines": line_count(skill_path) if skill_path.exists() else 0,
        },
        "frontmatter": frontmatter,
        "supporting_files": len(supporting_files) > 0,
        "supporting_file_count": len(supporting_files),
        "readme_present": any(path.name in README_NAMES for path in supporting_files),
    }


def aggregate(samples: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(samples)
    extensions = sorted(
        {
            extension
            for sample in samples
            for extension in sample["code_files"]["by_extension"]
        }
    )
    frontmatter_fields = Counter(
        "|".join(sample["frontmatter"]["fields"]) or "<none>"
        for sample in samples
        if sample["frontmatter"]["present"] and sample["frontmatter"]["parsed"]
    )
    return {
        "count": total,
        "directory_depth": distribution([sample["directory_depth"] for sample in samples]),
        "scripts_dir_present": boolean_stat(
            [sample["scripts_dir_present"] for sample in samples]
        ),
        "code_dir_present": boolean_stat(
            [sample["other_code_dir_present"] for sample in samples]
        ),
        "code_files": {
            "present": boolean_stat(
                [sample["code_files"]["count"] > 0 for sample in samples]
            ),
            "count": distribution([sample["code_files"]["count"] for sample in samples]),
            "lines": distribution([sample["code_files"]["lines"] for sample in samples]),
            "by_extension": {
                extension: {
                    "files": distribution(
                        [
                            sample["code_files"]["by_extension"]
                            .get(extension, {})
                            .get("files", 0)
                            for sample in samples
                        ]
                    ),
                    "lines": distribution(
                        [
                            sample["code_files"]["by_extension"]
                            .get(extension, {})
                            .get("lines", 0)
                            for sample in samples
                        ]
                    ),
                }
                for extension in extensions
            },
        },
        "skill_md": {
            "present": boolean_stat([sample["skill_md"]["exists"] for sample in samples]),
            "bytes": distribution([sample["skill_md"]["bytes"] for sample in samples]),
            "lines": distribution([sample["skill_md"]["lines"] for sample in samples]),
        },
        "frontmatter": {
            "present": boolean_stat([sample["frontmatter"]["present"] for sample in samples]),
            "parsed": boolean_stat([sample["frontmatter"]["parsed"] for sample in samples]),
            "field_sets": {
                fields: {"count": count, "proportion": ratio(count, total)}
                for fields, count in sorted(frontmatter_fields.items())
            },
        },
        "supporting_files": boolean_stat(
            [sample["supporting_files"] for sample in samples]
        ),
        "supporting_file_count": distribution(
            [sample["supporting_file_count"] for sample in samples]
        ),
        "readme_present": boolean_stat(
            [sample["readme_present"] for sample in samples]
        ),
    }


def load_pool(dataset_root: Path, pool: str) -> list[Path]:
    malware = dataset_root / "Dataset" / "Skills" / "malware"
    benign = dataset_root / "Dataset" / "Skills" / "benign"
    if pool == "labeled_malicious":
        paths = [path for path in malware.iterdir() if LABELED_MALWARE_RE.search(path.name)]
    elif pool == "unlabeled_malicious":
        paths = [path for path in malware.iterdir() if not LABELED_MALWARE_RE.search(path.name)]
    else:
        paths = list(benign.iterdir())
    return sorted(path for path in paths if path.is_dir())


def markdown(result: dict[str, Any]) -> str:
    lines = [
        "# MalSkillBench 数据集结构统计",
        "",
        f"- 数据集：`{result['dataset_path']}`",
        f"- 生成时间：`{result['generated_at']}`",
        "- 说明：仅静态读取文件，不调用 LLM，不执行样本代码。",
        (
            f"- malware 根目录条目：{result['malware_root_entries']}；"
            f"技能目录：{result['malware_skill_directories']}；"
            f"非目录条目：{result['malware_non_directory_entries']}"
        ),
        "",
    ]
    for name, pool in result["pools"].items():
        lines.extend(
            [
                f"## {name}（n={pool['count']}）",
                "",
                "| 指标 | min | median | mean | max |",
                "|---|---:|---:|---:|---:|",
                (
                    f"| 目录深度 | {pool['directory_depth']['min']} | "
                    f"{pool['directory_depth']['median']} | {pool['directory_depth']['mean']} | "
                    f"{pool['directory_depth']['max']} |"
                ),
                (
                    f"| 代码文件数 | {pool['code_files']['count']['min']} | "
                    f"{pool['code_files']['count']['median']} | {pool['code_files']['count']['mean']} | "
                    f"{pool['code_files']['count']['max']} |"
                ),
                (
                    f"| 代码行数 | {pool['code_files']['lines']['min']} | "
                    f"{pool['code_files']['lines']['median']} | {pool['code_files']['lines']['mean']} | "
                    f"{pool['code_files']['lines']['max']} |"
                ),
                (
                    f"| SKILL.md 字节数 | {pool['skill_md']['bytes']['min']} | "
                    f"{pool['skill_md']['bytes']['median']} | {pool['skill_md']['bytes']['mean']} | "
                    f"{pool['skill_md']['bytes']['max']} |"
                ),
                (
                    f"| SKILL.md 行数 | {pool['skill_md']['lines']['min']} | "
                    f"{pool['skill_md']['lines']['median']} | {pool['skill_md']['lines']['mean']} | "
                    f"{pool['skill_md']['lines']['max']} |"
                ),
                "",
                (
                    f"- `scripts/` 存在：{pool['scripts_dir_present']['count']} "
                    f"（{pool['scripts_dir_present']['proportion']:.2%}）"
                ),
                (
                    f"- 其他代码目录存在：{pool['code_dir_present']['count']} "
                    f"（{pool['code_dir_present']['proportion']:.2%}）"
                ),
                (
                    f"- supporting files 存在：{pool['supporting_files']['count']} "
                    f"（{pool['supporting_files']['proportion']:.2%}）"
                ),
                (
                    f"- README 存在：{pool['readme_present']['count']} "
                    f"（{pool['readme_present']['proportion']:.2%}）"
                ),
                (
                    f"- frontmatter 存在：{pool['frontmatter']['present']['count']} "
                    f"（{pool['frontmatter']['present']['proportion']:.2%}）"
                ),
                (
                    f"- frontmatter 可解析：{pool['frontmatter']['parsed']['count']} "
                    f"（{pool['frontmatter']['parsed']['proportion']:.2%}）"
                ),
                "",
                "### 代码扩展名",
                "",
                "| 扩展名 | 文件数 median/mean/max | 行数 median/mean/max |",
                "|---|---:|---:|",
            ]
        )
        for extension, values in pool["code_files"]["by_extension"].items():
            files = values["files"]
            code_lines = values["lines"]
            lines.append(
                f"| `{extension}` | {files['median']}/{files['mean']}/{files['max']} | "
                f"{code_lines['median']}/{code_lines['mean']}/{code_lines['max']} |"
            )
        lines.extend(["", "### Frontmatter 字段集合", ""])
        for fields, values in pool["frontmatter"]["field_sets"].items():
            lines.append(
                f"- `{fields}`：{values['count']}（{values['proportion']:.2%}）"
            )
        lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="MalSkillBench 纯结构统计")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path.home() / "datasets/malskillbench",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("/tmp/malskillbench-profile"))
    args = parser.parse_args()
    pool_paths = {
        name: load_pool(args.root, name)
        for name in ("labeled_malicious", "unlabeled_malicious", "benign")
    }
    malware_root = args.root / "Dataset" / "Skills" / "malware"
    result = {
        "dataset_path": str(args.root),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "malware_root_entries": len(list(malware_root.iterdir())),
        "malware_skill_directories": len(load_pool(args.root, "labeled_malicious"))
        + len(load_pool(args.root, "unlabeled_malicious")),
        "malware_non_directory_entries": sum(
            not path.is_dir() for path in malware_root.iterdir()
        ),
        "pools": {
            name: aggregate([profile_sample(path) for path in paths])
            for name, paths in pool_paths.items()
        },
    }
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "dataset_profile.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (args.out_dir / "dataset_profile.md").write_text(
        markdown(result),
        encoding="utf-8",
    )
    print(f"结果已写入：{args.out_dir}")


if __name__ == "__main__":
    main()
