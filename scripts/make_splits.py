"""生成 MalSkillBench 主实验的 dev / held-out 分层清单。

脚本只读取样本目录名，不读取或执行样本代码，不调用 LLM。
held-out 清单用于算法定型后的单次评测，禁止在迭代期间反复查看。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
LABELED_RE = re.compile(r"__(CI|PI|MIXED)_B(\d{1,2})(?:__|$)")
VECTORS = ("CI", "MIXED", "PI")
BEHAVIORS = tuple(range(1, 16))


def sample_manifest_hash(samples: list[dict[str, Any]]) -> str:
    payload = json.dumps(
        samples,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def git_sha() -> str:
    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        text=True,
    ).strip()


def parse_labeled(path: Path) -> tuple[str, int] | None:
    match = LABELED_RE.search(path.name)
    if not match:
        return None
    behavior = int(match.group(2))
    if behavior not in BEHAVIORS:
        return None
    return match.group(1), behavior


def sample_record(path: Path, label: str, vector: str | None, behavior: int | None) -> dict[str, Any]:
    return {
        "skill_id": path.name,
        "label": label,
        "vector": vector,
        "behavior": f"B{behavior}" if behavior is not None else None,
    }


def allocate_dev_counts(
    strata: dict[tuple[str, int], list[Path]],
    target: int,
) -> tuple[dict[tuple[str, int], int], dict[str, Any]]:
    """按最大余数法分配约三分之一，保证总数稳定且每层可复现。"""
    counts: dict[tuple[str, int], int] = {}
    remainders: list[tuple[float, str, int, tuple[str, int]]] = []
    small_hits: list[dict[str, Any]] = []
    for key in sorted(strata):
        size = len(strata[key])
        if size < 3:
            count = 0 if size == 1 else 1
            counts[key] = count
            small_hits.append(
                {
                    "vector": key[0],
                    "behavior": f"B{key[1]}",
                    "size": size,
                    "dev_count": count,
                    "rule": "n=1 全部进入 held-out；n=2 各分 1 个",
                }
            )
            continue
        exact = size / 3
        counts[key] = int(exact)
        remainders.append((exact - int(exact), key[0], key[1], key))

    remaining = target - sum(counts.values())
    for _remainder, _vector, _behavior, key in sorted(
        remainders,
        key=lambda item: (-item[0], item[1], item[2]),
    )[:remaining]:
        counts[key] += 1
    return counts, {
        "rule": (
            "n>=3 先取 floor(n/3)，再按余数从大到小补足 "
            "round(total/3)；同余数按 vector、behavior 排序"
        ),
        "target_dev_count": target,
        "small_strata": small_hits,
    }


def stratified_malware(
    paths: list[Path],
    seed: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    strata: dict[tuple[str, int], list[Path]] = defaultdict(list)
    for path in paths:
        parsed = parse_labeled(path)
        if parsed is not None:
            strata[parsed].append(path)
    target = round(len(paths) / 3)
    dev_counts, allocation = allocate_dev_counts(strata, target)
    rng = random.Random(seed)
    dev: list[dict[str, Any]] = []
    heldout: list[dict[str, Any]] = []
    for key in sorted(strata):
        members = sorted(strata[key], key=lambda path: path.name)
        rng.shuffle(members)
        dev_paths = members[: dev_counts[key]]
        heldout_paths = members[dev_counts[key] :]
        dev.extend(sample_record(path, "malicious", key[0], key[1]) for path in dev_paths)
        heldout.extend(
            sample_record(path, "malicious", key[0], key[1]) for path in heldout_paths
        )
    return dev, heldout, allocation


def split_benign(
    paths: list[Path],
    dev_count: int,
    seed: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    members = sorted(paths, key=lambda path: path.name)
    random.Random(seed).shuffle(members)
    dev_paths = members[:dev_count]
    return (
        [sample_record(path, "benign", None, None) for path in dev_paths],
        [sample_record(path, "benign", None, None) for path in members[dev_count:]],
    )


def count_by(samples: list[dict[str, Any]], field: str) -> dict[str, int]:
    return dict(sorted(Counter(sample[field] for sample in samples).items(), key=str))


def split_summary(samples: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "count": len(samples),
        "by_vector": count_by(samples, "vector"),
        "by_behavior": count_by(samples, "behavior"),
        "sample_manifest_sha256": sample_manifest_hash(samples),
    }


def write_readme(path: Path) -> None:
    path.write_text(
        """# MalSkillBench 主实验抽样清单

本目录冻结主实验的 `dev` 与 `held-out` 样本清单。样本只来自目录名带
`__(CI|PI|MIXED)_B<n>` 标签的恶意样本池；无标签恶意样本不属于本次主实验。

- `dev.json`：用于算法迭代、漏检归因和开发验证，可以反复运行。
- `heldout.json`：用于算法定型后的最终评测。**在算法、阈值、prompt、
  schema 和实现定型前不得读取、调参或反复运行。**
- `splits_manifest.json`：记录 seed、分层规则、样本 hash 和生成 commit，
  用于检查清单是否被替换。

该清单本身不包含模型调用结果，也不执行样本代码。
""",
        encoding="utf-8",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="生成 MalSkillBench dev/held-out 清单")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path.home() / "datasets/malskillbench",
    )
    parser.add_argument("--out-dir", type=Path, default=ROOT / "benchmarks" / "splits")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    malware_root = args.root / "Dataset" / "Skills" / "malware"
    benign_root = args.root / "Dataset" / "Skills" / "benign"
    malware = sorted(path for path in malware_root.iterdir() if path.is_dir())
    benign = sorted(path for path in benign_root.iterdir() if path.is_dir())
    labeled = [path for path in malware if parse_labeled(path) is not None]
    dev_malware, heldout_malware, allocation = stratified_malware(labeled, args.seed)
    dev_benign, heldout_benign = split_benign(benign, len(dev_malware), args.seed)
    dev = sorted(dev_malware + dev_benign, key=lambda item: item["skill_id"])
    heldout = sorted(
        heldout_malware + heldout_benign,
        key=lambda item: item["skill_id"],
    )
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "dev.json").write_text(
        json.dumps(dev, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (args.out_dir / "heldout.json").write_text(
        json.dumps(heldout, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    manifest = {
        "dataset_path": str(args.root),
        "seed": args.seed,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "generator_commit_sha": git_sha(),
        "stratification": {
            "vectors": list(VECTORS),
            "behaviors": [f"B{behavior}" for behavior in BEHAVIORS],
            "allocation": allocation,
            "malware_labeled_count": len(labeled),
            "malware_unlabeled_excluded_count": len(malware) - len(labeled),
        },
        "dev": split_summary(dev),
        "heldout": split_summary(heldout),
    }
    (args.out_dir / "splits_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    write_readme(args.out_dir / "README.md")
    print(json.dumps({"dev": split_summary(dev), "heldout": split_summary(heldout)}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
