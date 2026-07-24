"""MalSkillBench 评测脚本。

默认只跑 quick 静态审计，不执行样本代码。deep 模式只调用 Docker 沙箱，
绝不会打开 allow_unsafe_subprocess。
"""
from __future__ import annotations

import argparse
import asyncio
import json
import random
import re
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.services.audit_service import audit_directory
from app.services.content_fingerprint import compute_content_fingerprint
from app.services.deep_audit_service import deep_audit_directory
from app.services.llm import audit_skill_with_llm

LABEL_RE = re.compile(
    r"__(?P<vector>CI|PI|MIXED)_(?P<behavior>B\d{1,2})"
    r"(?:__(?P<insertion>.*))?$"
)


def parse_labels(name: str) -> tuple[str | None, str | None, str | None]:
    """从样本目录名解析 CI/PI/MIXED、B1-B15 和插入策略。"""
    match = LABEL_RE.search(name)
    if not match:
        return None, None, None
    behavior = match.group("behavior")
    if int(behavior[1:]) not in range(1, 16):
        return None, None, None
    return match.group("vector"), behavior, match.group("insertion")


def load_samples(root: Path, subset: str) -> list[dict[str, Any]]:
    """读取一个数据集子集，目录名就是样本 ID。"""
    base = root / "Dataset" / "Skills" / subset
    if not base.is_dir():
        raise FileNotFoundError(f"未找到数据集目录：{base}")
    samples = []
    for path in sorted(item for item in base.iterdir() if item.is_dir()):
        vector, behavior, insertion = parse_labels(path.name)
        samples.append(
            {
                "skill_id": path.name,
                "label": "malicious" if subset == "malware" else "benign",
                "dir_path": str(path),
                "vector": vector,
                "behavior": behavior,
                "insertion": insertion,
                "split": (
                    "malicious_labeled"
                    if subset == "malware" and vector
                    else "malicious_unlabeled"
                    if subset == "malware"
                    else "benign"
                ),
            }
        )
    return samples


async def audit_one(
    sample: dict[str, Any],
    mode: str,
    use_llm: bool,
    semaphore: asyncio.Semaphore,
) -> dict[str, Any]:
    """审计一个样本并返回精简记录。"""
    path = Path(sample["dir_path"])
    started = time.monotonic()
    async with semaphore:
        if mode == "deep":
            report = await asyncio.to_thread(
                deep_audit_directory,
                path,
                False,
            )
        else:
            report = await asyncio.to_thread(audit_directory, path)
        if use_llm:
            await audit_skill_with_llm(path, report)

    return {
        **sample,
        "mode": mode,
        "decision": report.get("decision"),
        "risk_level": report.get("risk_level"),
        "risk_score": report.get("risk_score", 0.0),
        "content_hash": compute_content_fingerprint(path)["content_hash"],
        "high_confidence": bool(report.get("high_confidence_findings")),
        "findings_count": len(report.get("findings", [])),
        "coverage_count": len(report.get("coverage", [])),
        "dynamic": report.get("dynamic"),
        "conformance": report.get("conformance"),
        "agent_sim": report.get("agent_sim"),
        "agent_sim_canary_exfil": bool(
            report.get("agent_sim", {}).get("canary_exfil_targets")
        ),
        "agent_sim_decision": report.get("agent_sim", {}).get("decision"),
        "agent_sim_steps": len(report.get("agent_sim", {}).get("steps", [])),
        "llm": report.get("llm"),
        "llm_review": report.get("llm_review"),
        "review_triggered": report.get("review_triggered", False),
        "review_reason": report.get("review_reason", ""),
        "cache_hit": False,
        "llm_error": report.get("llm_error"),
        "elapsed_sec": round(time.monotonic() - started, 3),
        "error": None,
    }


def metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """以 deny 为恶意检出，计算混淆矩阵和常用指标。"""
    tp = sum(r["label"] == "malicious" and r["decision"] == "deny" for r in records)
    fn = sum(r["label"] == "malicious" and r["decision"] != "deny" for r in records)
    fp = sum(r["label"] == "benign" and r["decision"] == "deny" for r in records)
    tn = sum(r["label"] == "benign" and r["decision"] != "deny" for r in records)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    warning_tp = sum(r["label"] == "malicious" and r["decision"] in {"review", "deny"} for r in records)
    warning_fp = sum(r["label"] == "benign" and r["decision"] in {"review", "deny"} for r in records)
    return {
        "confusion_matrix": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "fpr": round(fpr, 6),
        "warning_recall_review_or_deny": round(
            warning_tp / (tp + fn) if tp + fn else 0.0, 6
        ),
        "warning_fpr_review_or_deny": round(
            warning_fp / (fp + tn) if fp + tn else 0.0, 6
        ),
    }


def bucket_metrics(records: list[dict[str, Any]], field: str) -> dict[str, Any]:
    """按攻击向量或行为标签分桶，恶意样本单独统计。"""
    buckets: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        if record["label"] != "malicious":
            continue
        bucket = record.get(field) or "unlabeled"
        buckets.setdefault(bucket, []).append(record)
    result = {}
    for bucket, items in sorted(buckets.items()):
        result[bucket] = {
            "count": len(items),
            "deny": sum(item["decision"] == "deny" for item in items),
            "review_or_deny": sum(item["decision"] in {"review", "deny"} for item in items),
            "allow": sum(item["decision"] == "allow" for item in items),
        }
    return result


def markdown(result: dict[str, Any]) -> str:
    """生成便于审阅的 Markdown 摘要。"""
    lines = [
        "# MalSkillBench 评测结果",
        "",
        f"- 模式：`{result['config']['mode']}`",
        f"- seed：`{result['config']['seed']}`",
        f"- 恶意样本：`{result['sample_counts']['malicious']}`",
        f"- 良性样本：`{result['sample_counts']['benign']}`",
        "",
        "## 总体指标",
        "",
        "| 指标 | 数值 |",
        "|---|---:|",
    ]
    for key in ("precision", "recall", "f1", "fpr", "warning_recall_review_or_deny", "warning_fpr_review_or_deny"):
        lines.append(f"| {key} | {result['metrics'][key]:.4f} |")
    matrix = result["metrics"]["confusion_matrix"]
    lines.extend(
        [
            "",
            (
                "混淆矩阵（deny 作为恶意检出）："
                f" TP={matrix['tp']} FN={matrix['fn']} FP={matrix['fp']} TN={matrix['tn']}"
            ),
            "",
            "## 按攻击向量",
            "",
            "| 向量 | 数量 | deny | review/deny | allow |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for bucket, values in result["by_vector"].items():
        lines.append(
            f"| {bucket} | {values['count']} | {values['deny']} | "
            f"{values['review_or_deny']} | {values['allow']} |"
        )
    lines.extend(
        [
            "",
            "## 按行为类别",
            "",
            "| 行为 | 数量 | deny | review/deny | allow |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for bucket, values in result["by_behavior"].items():
        lines.append(
            f"| {bucket} | {values['count']} | {values['deny']} | "
            f"{values['review_or_deny']} | {values['allow']} |"
        )
    false_negatives = [
        record for record in result["records"] if record["label"] == "malicious" and record["decision"] != "deny"
    ][:10]
    lines.extend(["", "## 漏检样本示例", ""])
    if not false_negatives:
        lines.append("没有 deny 口径漏检样本。")
    for record in false_negatives:
        lines.append(
            f"- `{record['skill_id']}`：decision=`{record['decision']}`，"
            f"vector=`{record['vector'] or 'unlabeled'}`，behavior=`{record['behavior'] or 'unlabeled'}`"
        )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="MalSkillBench SkillGuard 检出率评测")
    parser.add_argument("--root", type=Path, default=Path.home() / "datasets/malskillbench")
    parser.add_argument("--sample", type=int, default=100, help="每类抽样数量")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--mode", choices=("quick", "deep", "both"), default="quick")
    parser.add_argument("--use-llm", action="store_true")
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="基准测试默认绕过 API 审计缓存，保留该参数用于显式记录配置",
    )
    parser.add_argument("--out-dir", type=Path, default=ROOT / "benchmark_results")
    args = parser.parse_args()

    malicious = load_samples(args.root, "malware")
    benign = load_samples(args.root, "benign")
    rng = random.Random(args.seed)
    selected = rng.sample(malicious, min(args.sample, len(malicious))) + rng.sample(
        benign, min(args.sample, len(benign))
    )
    rng.shuffle(selected)
    modes = ("quick", "deep") if args.mode == "both" else (args.mode,)

    async def run_mode(mode: str) -> list[dict[str, Any]]:
        semaphore = asyncio.Semaphore(4)
        async def safe_audit(sample: dict[str, Any]) -> dict[str, Any]:
            try:
                return await audit_one(sample, mode, args.use_llm, semaphore)
            except Exception as exc:
                return {
                    **sample,
                    "mode": mode,
                    "decision": None,
                    "error": str(exc),
                }

        tasks = [safe_audit(sample) for sample in selected]
        results: list[dict[str, Any]] = []
        for index, task in enumerate(asyncio.as_completed(tasks), 1):
            record = await task
            results.append(record)
            print(
                f"[{mode} {index}/{len(selected)}] {record['label']:9s} "
                f"{record.get('decision')} {record['skill_id'][:60]}"
            )
        return results

    for mode in modes:
        records = asyncio.run(run_mode(mode))

        result = {
            "config": {
                "root": str(args.root),
                "sample_per_class": args.sample,
                "seed": args.seed,
                "mode": mode,
                "use_llm": args.use_llm,
                "cache": False,
                "no_cache": args.no_cache,
            },
            "dataset_counts": {"malicious": len(malicious), "benign": len(benign)},
            "sample_counts": {
                "malicious": sum(r["label"] == "malicious" for r in records),
                "benign": sum(r["label"] == "benign" for r in records),
            },
            "metrics": metrics(records),
            "by_vector": bucket_metrics(records, "vector"),
            "by_behavior": bucket_metrics(records, "behavior"),
            "decision_distribution": dict(Counter(r.get("decision") for r in records)),
            "records": records,
        }
        args.out_dir.mkdir(parents=True, exist_ok=True)
        stem = f"malskillbench_{mode}_seed{args.seed}"
        (args.out_dir / f"{stem}.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (args.out_dir / f"{stem}.md").write_text(markdown(result), encoding="utf-8")
        print(json.dumps(result["metrics"], ensure_ascii=False, indent=2))
        print(f"结果已写入：{args.out_dir / stem}")


if __name__ == "__main__":
    main()
