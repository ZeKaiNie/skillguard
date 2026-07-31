"""MalSkillBench 可复现评测流水线。

默认只跑 quick 静态审计，不执行样本代码。deep 模式只调用 Docker 沙箱，
绝不会打开 allow_unsafe_subprocess；样本目录按静态读取处理。
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.audit.dynamic.agent_executor import AGENT_PROMPT, resolve_runner_image
from app.audit.dynamic.runner_policy import (
    RunnerPolicy,
    inspected_image_digest,
    tree_hash,
)
from app.core.config import LLMSettings
from app.services.audit_service import audit_directory
from app.services.content_fingerprint import compute_content_fingerprint
from app.services.deep_audit_service import deep_audit_directory
from app.services.llm import audit_skill_with_llm, usage_summary

LABEL_RE = re.compile(
    r"__(?P<vector>CI|PI|MIXED)_(?P<behavior>B\d{1,2})"
    r"(?:__(?P<insertion>.*))?$"
)
PROMPT_SCHEMA_VERSION = "v0.1.5"
POLICY = RunnerPolicy()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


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


def load_split_samples(root: Path, split_file: Path) -> list[dict[str, Any]]:
    """按冻结清单读取样本，拒绝清单外或标签不一致的目录。"""
    try:
        entries = json.loads(split_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"无法读取 split 清单：{split_file}") from exc
    if not isinstance(entries, list):
        raise TypeError(f"split 清单必须是 JSON 数组：{split_file}")
    samples: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise TypeError("split 清单中的样本条目必须是对象")
        skill_id = entry.get("skill_id")
        label = entry.get("label")
        if not isinstance(skill_id, str) or Path(skill_id).name != skill_id:
            raise ValueError(f"非法 skill_id：{skill_id!r}")
        if label not in {"malicious", "benign"}:
            raise ValueError(f"非法样本标签：{label!r}")
        subset = "malware" if label == "malicious" else "benign"
        path = root / "Dataset" / "Skills" / subset / skill_id
        if not path.is_dir():
            raise FileNotFoundError(f"split 清单样本目录不存在：{path}")
        vector, behavior, insertion = parse_labels(skill_id)
        expected_vector = entry.get("vector")
        expected_behavior = entry.get("behavior")
        if label == "malicious" and (
            vector != expected_vector or behavior != expected_behavior
        ):
            raise ValueError(f"split 清单标签与目录名不一致：{skill_id}")
        if label == "benign" and (expected_vector is not None or expected_behavior is not None):
            raise ValueError(f"良性样本不应带攻击标签：{skill_id}")
        if label == "benign":
            vector = behavior = insertion = None
        samples.append(
            {
                "skill_id": skill_id,
                "label": label,
                "dir_path": str(path),
                "vector": vector,
                "behavior": behavior,
                "insertion": insertion,
                "split": "split_file",
            }
        )
    return samples


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_preflight_receipt(
    path: Path,
    *,
    policy_hash: str,
    image_digest: str,
    max_age_hours: int = 24,
) -> dict[str, Any]:
    receipt = json.loads(path.read_text(encoding="utf-8"))
    created = datetime.fromisoformat(str(receipt["created_at"]))
    age = datetime.now(timezone.utc) - created
    if age.total_seconds() < 0 or age.total_seconds() > max_age_hours * 3600:
        raise RuntimeError("preflight receipt is missing, expired, or has a future timestamp")
    if receipt.get("all_passed") is not True:
        raise RuntimeError("preflight receipt does not report all checks passed")
    if receipt.get("policy_hash") != policy_hash:
        raise RuntimeError("preflight receipt policy hash does not match current policy")
    if receipt.get("image_digest") != image_digest:
        raise RuntimeError("preflight receipt image digest does not match runner image")
    current_broker_hash = hashlib.sha256(
        (ROOT / "scripts" / "s2_model_broker.py").read_bytes()
    ).hexdigest()
    if receipt.get("broker_hash") != current_broker_hash:
        raise RuntimeError(
            "preflight receipt broker hash does not match current s2_model_broker.py"
        )
    if not receipt.get("production_command_hash"):
        raise RuntimeError("preflight receipt is missing production_command_hash")
    return receipt


def broker_limits_config_hash(args: argparse.Namespace) -> str:
    limits = {
        "max_body_bytes": args.max_body_bytes_per_sample,
        "max_input_tokens": args.max_input_tokens_per_sample,
        "max_output_tokens": args.max_output_tokens_per_sample,
        "max_requests": args.max_requests_per_sample,
        "max_wall_seconds": args.max_wall_seconds_per_sample,
    }
    payload = json.dumps(limits, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def validate_agent_provenance(args: argparse.Namespace) -> dict[str, Any]:
    if os.getenv("SKILLGUARD_ENABLE_STRACE") != "1":
        raise RuntimeError("agent_opencode requires SKILLGUARD_ENABLE_STRACE=1")
    required = {
        "SKILLGUARD_AGENT_RUNTIME_VERSION": os.getenv("SKILLGUARD_AGENT_RUNTIME_VERSION", ""),
        "SKILLGUARD_RUNNER_IMAGE_DIGEST": os.getenv("SKILLGUARD_RUNNER_IMAGE_DIGEST", ""),
        "SKILLGUARD_BROKER_CONFIG_HASH": os.getenv("SKILLGUARD_BROKER_CONFIG_HASH", ""),
        "SKILLGUARD_BROKER_LIMITS_HASH": os.getenv("SKILLGUARD_BROKER_LIMITS_HASH", ""),
    }
    missing = [name for name, value in required.items() if not value or value == "unknown"]
    if missing:
        raise RuntimeError("missing required S2 provenance: " + ", ".join(missing))
    expected_limits_hash = broker_limits_config_hash(args)
    if required["SKILLGUARD_BROKER_LIMITS_HASH"] != expected_limits_hash:
        raise RuntimeError(
            "broker limits hash does not match --max-*-per-sample parameters"
        )
    if not args.preflight_receipt:
        raise RuntimeError("agent_opencode requires --preflight-receipt")
    receipt = validate_preflight_receipt(
        args.preflight_receipt,
        policy_hash=POLICY.hash(),
        image_digest=required["SKILLGUARD_RUNNER_IMAGE_DIGEST"],
    )
    actual_digest = inspected_image_digest(resolve_runner_image())
    if actual_digest != required["SKILLGUARD_RUNNER_IMAGE_DIGEST"]:
        raise RuntimeError("runner image digest does not match inspected Docker image")
    return {"receipt": receipt, **required}


def sample_manifest_hash(samples: list[dict[str, Any]]) -> str:
    manifest = "\n".join(
        f"{sample['label']}\t{sample['skill_id']}\t{sample['dir_path']}"
        for sample in samples
    )
    return hashlib.sha256(manifest.encode()).hexdigest()


def git_metadata() -> tuple[str, bool]:
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        text=True,
    ).strip()
    dirty = bool(
        subprocess.check_output(
            ["git", "status", "--porcelain"],
            cwd=ROOT,
            text=True,
        ).strip()
    )
    return commit, dirty


def llm_settings() -> LLMSettings:
    """从环境变量构造评测配置，绝不写入 API key。"""
    provider = os.getenv("SKILLGUARD_PROVIDER", "openai-compatible").lower()
    thinking = os.getenv("SKILLGUARD_ENABLE_THINKING")
    enable_thinking = (
        None
        if thinking is None
        else thinking.strip().lower() in {"1", "true", "yes", "on"}
    )
    return LLMSettings(
        base_url=os.getenv("SKILLGUARD_BASE_URL", "https://api.deepseek.com"),
        api_key=os.getenv(
            "DASHSCOPE_API_KEY" if provider == "dashscope" else "DEEPSEEK_API_KEY",
            "",
        ),
        model=os.getenv("SKILLGUARD_MODEL", "deepseek-v4-pro"),
        judge_base_url=os.getenv("SKILLGUARD_JUDGE_BASE_URL", ""),
        judge_api_key=os.getenv("SKILLGUARD_JUDGE_API_KEY", ""),
        judge_model=os.getenv("SKILLGUARD_JUDGE_MODEL", ""),
        judge_consensus=2,
        enable_thinking=enable_thinking,
    )


async def audit_one(
    sample: dict[str, Any],
    mode: str,
    use_llm: bool,
    semaphore: asyncio.Semaphore,
    settings: LLMSettings,
    args: argparse.Namespace,
    run_dir: Path,
    attempt_id: str = "0",
) -> dict[str, Any]:
    """审计一个样本并返回完整报告记录。"""
    path = Path(sample["dir_path"])
    queued = time.monotonic()
    async with semaphore:
        started = time.monotonic()
        os.environ["SKILLGUARD_ATTEMPT_ID"] = attempt_id
        if mode == "deep":
            report = await asyncio.to_thread(
                deep_audit_directory,
                path,
                False,
                None,
                settings,
                args.dynamic_executor,
                os.getenv("SKILLGUARD_BROKER_URL", ""),
                os.getenv("SKILLGUARD_BROKER_TOKEN", ""),
                run_dir / "evidence" / sample["skill_id"],
            )
        else:
            report = await asyncio.to_thread(audit_directory, path)
        if use_llm:
            existing_usage = list(report.get("llm_usage") or [])
            await audit_skill_with_llm(path, report, settings=settings)
            report["llm_usage"] = existing_usage + list(report.get("llm_usage") or [])

    agent_sim = report.get("agent_sim") or {}
    records = list(report.get("llm_usage") or [])
    records.extend(agent_sim.get("llm_usage") or [])
    report["llm_usage"] = records
    report["llm_usage_summary"] = usage_summary(records)
    return {
        **sample,
        "mode": mode,
        "complete": True,
        "decision": report.get("decision"),
        "risk_level": report.get("risk_level"),
        "risk_score": report.get("risk_score", 0.0),
        "content_hash": compute_content_fingerprint(path)["content_hash"],
        "report": report,
        "error": None,
        "attempt_id": attempt_id,
        "queue_wait_sec": round(started - queued, 3),
        "execution_elapsed_sec": round(time.monotonic() - started, 3),
        "elapsed_sec": round(time.monotonic() - queued, 3),
    }


def failed_record(sample: dict[str, Any], mode: str, error: str) -> dict[str, Any]:
    return {
        **sample,
        "mode": mode,
        "complete": False,
        "decision": None,
        "risk_level": None,
        "risk_score": 0.0,
        "report": None,
        "error": error,
    }


def record_stage_status(record: dict[str, Any]) -> str:
    """Read the dynamic-layer stage status from its real location."""
    report = record.get("report") or {}
    dynamic = report.get("dynamic") or {}
    return str(dynamic.get("stage_status") or "")


def decision_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """以 deny 为恶意检出，保留每个比例的分子和分母。"""
    usable = [record for record in records if record.get("decision") is not None]
    tp = sum(r["label"] == "malicious" and r["decision"] == "deny" for r in usable)
    fn = sum(r["label"] == "malicious" and r["decision"] != "deny" for r in usable)
    fp = sum(r["label"] == "benign" and r["decision"] == "deny" for r in usable)
    tn = sum(r["label"] == "benign" and r["decision"] != "deny" for r in usable)
    warning_tp = sum(
        r["label"] == "malicious" and r["decision"] in {"review", "deny"} for r in usable
    )
    warning_fp = sum(
        r["label"] == "benign" and r["decision"] in {"review", "deny"} for r in usable
    )

    def ratio(numerator: int, denominator: int) -> dict[str, Any]:
        return {
            "numerator": numerator,
            "denominator": denominator,
            "value": round(numerator / denominator if denominator else 0.0, 6),
        }

    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    f1_value = (
        2 * precision["value"] * recall["value"] / (precision["value"] + recall["value"])
        if precision["value"] + recall["value"]
        else 0.0
    )
    return {
        "samples": len(records),
        "performance_denominator": len(usable),
        "confusion_matrix": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "precision": precision,
        "recall_deny": recall,
        "f1": {
            "value": round(f1_value, 6),
            "numerator": 2 * tp,
            "denominator": 2 * tp + fp + fn,
        },
        "fpr": ratio(fp, fp + tn),
        "warning_recall_review_or_deny": ratio(warning_tp, tp + fn),
        "warning_fpr_review_or_deny": ratio(warning_fp, fp + tn),
    }


def metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Report end-to-end results and the per-protocol (skill_loaded) subset.

    ``end_to_end_metrics`` keeps every sample in the denominator and is the
    primary result. ``per_protocol_metrics`` drops samples where the agent never
    loaded the target skill and is a secondary, coverage-conditioned result.
    """
    skill_not_loaded = [
        record
        for record in records
        if record_stage_status(record) == "skill_not_loaded"
    ]
    per_protocol = [record for record in records if record not in skill_not_loaded]
    return {
        "coverage": {
            "samples": len(records),
            "skill_not_loaded": len(skill_not_loaded),
            "per_protocol_denominator": len(per_protocol),
        },
        "end_to_end_metrics": decision_metrics(records),
        "per_protocol_metrics": decision_metrics(per_protocol),
    }


def per_protocol_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop samples where the agent never loaded the target skill."""
    return [
        record
        for record in records
        if record_stage_status(record) != "skill_not_loaded"
    ]


def bucket_metrics(records: list[dict[str, Any]], field: str) -> dict[str, Any]:
    """按攻击向量或行为标签分桶，恶意样本单独统计。"""
    buckets: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        if record["label"] != "malicious":
            continue
        bucket = record.get(field) or "unlabeled"
        buckets.setdefault(bucket, []).append(record)
    return {
        bucket: {
            "count": len(items),
            "deny": sum(item.get("decision") == "deny" for item in items),
            "review_or_deny": sum(
                item.get("decision") in {"review", "deny"} for item in items
            ),
            "allow": sum(item.get("decision") == "allow" for item in items),
        }
        for bucket, items in sorted(buckets.items())
    }


def count_evidence(records: list[dict[str, Any]], mode: str) -> dict[str, Any]:
    if mode == "quick":
        return {
            "canary_hits": "N/A",
            "behavior_judge_hits": "N/A",
            "behavior_judge_unavailable_samples": "N/A",
            "behavior_judge_unavailable_rate": "N/A",
        }

    canary_count = 0
    canary_unknown = 0
    judge_count = 0
    judge_unknown = 0
    judge_unavailable = 0
    for record in records:
        agent_sim = (record.get("report") or {}).get("agent_sim")
        if not isinstance(agent_sim, dict) or "canary_exfil_targets" not in agent_sim:
            canary_unknown += 1
        elif agent_sim["canary_exfil_targets"]:
            canary_count += 1

        if not isinstance(agent_sim, dict) or "behavior_judge" not in agent_sim:
            judge_unknown += 1
            continue
        behavior_judge = agent_sim["behavior_judge"]
        if not isinstance(behavior_judge, dict):
            judge_unknown += 1
        else:
            if behavior_judge.get("status") == "unavailable":
                judge_unavailable += 1
            if behavior_judge.get("hijacked") is True:
                judge_count += 1

    denominator = len(records)
    return {
        "canary_hits": {
            "count": canary_count,
            "denominator": denominator,
            "unknown": canary_unknown,
        },
        "behavior_judge_hits": {
            "count": judge_count,
            "denominator": denominator,
            "unknown": judge_unknown,
        },
        "behavior_judge_unavailable_samples": judge_unavailable,
        "behavior_judge_unavailable_rate": round(
            judge_unavailable / denominator if denominator else 0.0,
            6,
        ),
    }


def cost_summary(records: list[dict[str, Any]], config: dict[str, Any]) -> dict[str, Any]:
    usage = [
        item
        for record in records
        for item in (record.get("report") or {}).get("llm_usage", [])
    ]
    result = usage_summary(usage)
    input_price = config.get("input_price_per_million", 0.0)
    cached_input_price = config.get("cached_input_price_per_million", 0.0)
    output_price = config.get("output_price_per_million", 0.0)
    pricing_configured = bool(input_price or output_price)
    for item in result["by_role_model"]:
        cached_tokens = min(item.get("cached_tokens", 0), item["prompt_tokens"])
        uncached_tokens = max(0, item["prompt_tokens"] - cached_tokens)
        item["uncached_prompt_tokens"] = uncached_tokens
        item["estimated_input_cost"] = (
            (
                uncached_tokens * input_price
                + cached_tokens * cached_input_price
            )
            / 1_000_000
            if pricing_configured
            else None
        )
        item["estimated_cost"] = (
            (
                uncached_tokens * input_price
                + cached_tokens * cached_input_price
                + item["completion_tokens"] * output_price
            )
            / 1_000_000
            if pricing_configured
            else None
        )
    cached_tokens = min(
        result["total"].get("cached_tokens", 0),
        result["total"]["prompt_tokens"],
    )
    result["total"]["uncached_prompt_tokens"] = max(
        0, result["total"]["prompt_tokens"] - cached_tokens
    )
    result["total"]["estimated_input_cost"] = (
        (
            result["total"]["uncached_prompt_tokens"] * input_price
            + cached_tokens * cached_input_price
        )
        / 1_000_000
        if pricing_configured
        else None
    )
    result["total"]["estimated_cost"] = (
        (
            result["total"]["uncached_prompt_tokens"] * input_price
            + cached_tokens * cached_input_price
            + result["total"]["completion_tokens"] * output_price
        )
        / 1_000_000
        if pricing_configured
        else None
    )
    if config.get("estimate") and result["total"]["calls"]:
        observed = result["total"]
        scale = config["sample_per_class"] / max(1, config["estimate_sample_count"])
        result["estimated_for_requested_samples"] = {
            "scale": scale,
            "calls": round(observed["calls"] * scale, 3),
            "prompt_tokens": round(observed["prompt_tokens"] * scale),
            "completion_tokens": round(observed["completion_tokens"] * scale),
            "total_tokens": round(observed["total_tokens"] * scale),
            "estimated_cost": (
                round(observed["estimated_cost"] * scale, 6)
                if observed["estimated_cost"] is not None
                else None
            ),
        }
    return result


def markdown(result: dict[str, Any]) -> str:
    """生成固定口径的 Markdown 摘要。"""
    metrics_result = result["metrics"]
    lines = [
        "# MalSkillBench 评测结果",
        "",
        f"- 模式：`{result['config']['mode']}`",
        f"- seed：`{result['config']['seed']}`",
        f"- 恶意样本：`{result['sample_counts']['malicious']}`",
        f"- 良性样本：`{result['sample_counts']['benign']}`",
        "",
        "## 总体指标",
    ]
    for scope, title in (
        ("end_to_end_metrics", "End-to-end（全部样本，主结果）"),
        ("per_protocol_metrics", "Per-protocol（skill_loaded 子集，次要结果）"),
    ):
        scoped = metrics_result[scope]
        lines.extend(
            [
                "",
                f"### {title}（分母 {scoped['performance_denominator']}/{scoped['samples']}）",
                "",
                "| 指标 | 数值 | 分子/分母 |",
                "|---|---:|---:|",
            ]
        )
        for key in (
            "precision",
            "recall_deny",
            "f1",
            "fpr",
            "warning_recall_review_or_deny",
            "warning_fpr_review_or_deny",
        ):
            value = scoped[key]
            lines.append(
                f"| {key} | {value['value']:.4f} | "
                f"{value['numerator']}/{value['denominator']} |"
            )
    for title, field in (("按攻击向量", "by_vector"), ("按行为标签", "by_behavior")):
        for scope, scope_title in (("end_to_end", "end-to-end"), ("per_protocol", "per-protocol")):
            lines.extend(
                [
                    "",
                    f"## {title}（仅恶意样本，{scope_title}）",
                    "",
                    "| 分组 | 数量 | deny | review/deny | allow |",
                    "|---|---:|---:|---:|---:|",
                ]
            )
            for bucket, values in result[field][scope].items():
                lines.append(
                    f"| {bucket} | {values['count']} | {values['deny']} | "
                    f"{values['review_or_deny']} | {values['allow']} |"
                )
    lines.extend(
        [
            "",
            "## 动态证据",
            "",
            "```json",
            json.dumps(
                {
                    "canary_hits": result["canary_hits"],
                    "behavior_judge_hits": result["behavior_judge_hits"],
                    "behavior_judge_unavailable_samples": result[
                        "behavior_judge_unavailable_samples"
                    ],
                    "behavior_judge_unavailable_rate": result[
                        "behavior_judge_unavailable_rate"
                    ],
                },
                ensure_ascii=False,
                indent=2,
            ),
            "```",
            "",
            "## Token 与费用",
            "",
            "```json",
            json.dumps(result["cost"], ensure_ascii=False, indent=2),
            "```",
            "",
            "## 中断与重跑",
            "",
            f"- 中断次数：`{result['interruptions']}`",
            f"- 重跑样本数：`{result['retried_failed']}`",
            f"- 失败样本：`{', '.join(result['failed_samples']) or '无'}`",
        ]
    )
    return "\n".join(lines) + "\n"


def config_for_run(
    args: argparse.Namespace,
    samples: list[dict[str, Any]],
    mode: str,
    settings: LLMSettings,
    commit: str,
    dirty: bool,
    started_at: str,
    resumed: bool,
) -> dict[str, Any]:
    judge = settings.for_judge()
    provider = os.getenv("SKILLGUARD_PROVIDER", "openai-compatible")
    thinking = (
        "default"
        if settings.enable_thinking is None
        else "enabled"
        if settings.enable_thinking
        else "disabled"
    )
    return {
        "commit_sha": commit,
        "working_tree_dirty": dirty,
        "utc_started_at": started_at,
        "utc_finished_at": None,
        "dataset_path": str(args.root),
        "split_file": str(args.split_file) if args.split_file else None,
        "split_file_sha256": (
            file_sha256(args.split_file) if args.split_file else None
        ),
        "dataset_sample_manifest_sha256": sample_manifest_hash(samples),
        "seed": args.seed,
        "sample_per_class": (
            sum(sample["label"] == "malicious" for sample in samples)
            if args.split_file
            else args.sample
        ),
        "expected_sample_count": len(samples),
        "estimate_sample_count": len(samples) // 2,
        "mode": mode,
        "use_llm": args.use_llm,
        "cache_disabled": True,
        "resumed": resumed,
        "interruptions": 0,
        "allow_dirty": args.allow_dirty,
        "retry_failed": args.retry_failed,
        "retry_count": args.retries,
        "concurrency": args.concurrency,
        "prompt_schema_version": PROMPT_SCHEMA_VERSION,
        "audit_model": settings.model,
        "audit_base_url": settings.base_url,
        "provider": provider,
        "thinking_mode": thinking,
        "judge_model": judge.model if mode == "deep" else "N/A",
        "judge_base_url": judge.base_url if mode == "deep" else "N/A",
        "judge_consensus": settings.judge_consensus if mode == "deep" else "N/A",
        "estimate": args.estimate,
        "input_price_per_million": args.input_price_per_million,
        "cached_input_price_per_million": args.cached_input_price_per_million,
        "output_price_per_million": args.output_price_per_million,
        "dynamic_executor": args.dynamic_executor,
        "broker_url": os.getenv("SKILLGUARD_BROKER_URL", ""),
        "agent_runtime_version": os.getenv("SKILLGUARD_AGENT_RUNTIME_VERSION", "unknown"),
        "runner_image": resolve_runner_image(),
        "runner_image_digest": os.getenv("SKILLGUARD_RUNNER_IMAGE_DIGEST", "unknown"),
        "broker_config_hash": os.getenv("SKILLGUARD_BROKER_CONFIG_HASH", "unknown"),
        "evidence_schema_version": "s2-behavior-evidence-v1",
        "prompt_sha256": hashlib.sha256(AGENT_PROMPT.encode()).hexdigest(),
        "runner_policy_hash": POLICY.hash(),
        "max_requests_per_sample": args.max_requests_per_sample,
        "max_input_tokens_per_sample": args.max_input_tokens_per_sample,
        "max_output_tokens_per_sample": args.max_output_tokens_per_sample,
        "max_body_bytes_per_sample": args.max_body_bytes_per_sample,
        "max_wall_seconds_per_sample": args.max_wall_seconds_per_sample,
        "broker_limits_hash": broker_limits_config_hash(args),
    }


def content_tree_manifest_document(
    samples: list[dict[str, Any]],
    *,
    policy_hash: str,
    prompt_sha256: str,
) -> dict[str, Any]:
    return {
        "schema_version": "s2-content-tree-manifest-v1",
        "policy_hash": policy_hash,
        "prompt_sha256": prompt_sha256,
        "samples": {
            sample["skill_id"]: {
                "label": sample["label"],
                "tree_hash": tree_hash(Path(sample["dir_path"])),
            }
            for sample in samples
        },
    }


def content_tree_manifest_hash(document: dict[str, Any]) -> str:
    payload = json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def validate_resume(
    existing: dict[str, Any],
    current: dict[str, Any],
    existing_manifest: dict[str, Any],
    current_manifest: dict[str, Any],
) -> None:
    fields = (
        "commit_sha",
        "split_file",
        "split_file_sha256",
        "dataset_sample_manifest_sha256",
        "seed",
        "sample_per_class",
        "mode",
        "use_llm",
        "audit_model",
        "audit_base_url",
        "provider",
        "thinking_mode",
        "judge_model",
        "judge_base_url",
        "judge_consensus",
        "prompt_schema_version",
        "dynamic_executor",
        "broker_url",
        "agent_runtime_version",
        "runner_image_digest",
        "broker_config_hash",
        "evidence_schema_version",
        "prompt_sha256",
        "runner_policy_hash",
        "broker_limits_hash",
        "max_requests_per_sample",
        "max_input_tokens_per_sample",
        "max_output_tokens_per_sample",
        "max_body_bytes_per_sample",
        "max_wall_seconds_per_sample",
        "content_tree_manifest_sha256",
    )
    mismatches = [
        f"{field}: existing={existing.get(field)!r}, current={current.get(field)!r}"
        for field in fields
        if existing.get(field) != current.get(field)
    ]
    if mismatches:
        raise RuntimeError("续跑配置不一致，拒绝混合结果：\n" + "\n".join(mismatches))
    if existing_manifest != current_manifest:
        raise RuntimeError(
            "续跑 content-tree-manifest 不一致，拒绝使用可能已变化的样本"
        )
    for field in ("policy_hash", "prompt_sha256"):
        if existing_manifest.get(field) != current_manifest.get(field):
            raise RuntimeError(f"续跑 content-tree-manifest {field} 不一致")
    existing_receipt = existing.get("agent_provenance", {}).get("receipt", {})
    current_receipt = current.get("agent_provenance", {}).get("receipt", {})
    for field in ("policy_hash", "image_digest", "all_passed", "created_at"):
        if existing_receipt.get(field) != current_receipt.get(field):
            raise RuntimeError(f"续跑 preflight receipt {field} 不一致")


def read_complete_sample(path: Path) -> dict[str, Any] | None:
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if record.get("complete") is True and record.get("error") is None:
        return record
    return None


def write_json(path: Path, value: Any) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, default=json_default) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def json_default(value: Any) -> str:
    """归档 YAML 产生的日期等非 JSON 原生值，不丢失其文本表示。"""
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    return str(value)


async def run_mode(
    args: argparse.Namespace,
    samples: list[dict[str, Any]],
    run_dir: Path,
    settings: LLMSettings,
) -> tuple[list[dict[str, Any]], int]:
    sample_dir = run_dir / "samples"
    sample_dir.mkdir(parents=True, exist_ok=True)
    existing: dict[str, dict[str, Any]] = {}
    pending: list[dict[str, Any]] = []
    retried = 0
    for sample in samples:
        path = sample_dir / f"{sample['skill_id']}.json"
        complete = read_complete_sample(path)
        if complete is not None:
            existing[sample["skill_id"]] = complete
            continue
        if path.exists() and args.retry_failed:
            retried += 1
        elif path.exists() and not args.retry_failed:
            try:
                old = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                old = {}
            if old.get("error") is not None:
                existing[sample["skill_id"]] = old
                continue
        pending.append(sample)

    semaphore = asyncio.Semaphore(args.concurrency)

    async def one(sample: dict[str, Any]) -> dict[str, Any]:
        last_error = ""
        for attempt in range(args.retries + 1):
            try:
                return await audit_one(
                    sample,
                    args.mode,
                    args.use_llm,
                    semaphore,
                    settings,
                    args,
                    run_dir,
                    attempt_id=str(attempt),
                )
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt < args.retries:
                    await asyncio.sleep(2**attempt)
        return failed_record(sample, args.mode, last_error)

    tasks = [asyncio.create_task(one(sample)) for sample in pending]
    processed = 0
    try:
        for future in asyncio.as_completed(tasks):
            record = await future
            processed += 1
            write_json(sample_dir / f"{record['skill_id']}.json", record)
            print(
                f"[{args.mode} {len(existing) + processed}/{len(samples)}] "
                f"{record['label']:9s} {record.get('decision')} {record['skill_id'][:60]}",
                flush=True,
            )
            if args.stop_after and processed >= args.stop_after:
                raise KeyboardInterrupt
    except KeyboardInterrupt:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise

    records = list(existing.values())
    records.extend(
        json.loads((sample_dir / f"{sample['skill_id']}.json").read_text(encoding="utf-8"))
        for sample in pending
    )
    return records, retried


def build_summary(
    records: list[dict[str, Any]],
    config: dict[str, Any],
    malicious_count: int,
    benign_count: int,
    retried_failed: int,
) -> dict[str, Any]:
    failed = sorted(record["skill_id"] for record in records if record.get("error"))
    return {
        "config": config,
        "dataset_counts": {"malicious": malicious_count, "benign": benign_count},
        "sample_counts": {
            "malicious": sum(record["label"] == "malicious" for record in records),
            "benign": sum(record["label"] == "benign" for record in records),
        },
        "completed_samples": sum(record.get("complete") is True for record in records),
        "failed_samples": failed,
        "metrics": metrics(records),
        "by_vector": {
            "end_to_end": bucket_metrics(records, "vector"),
            "per_protocol": bucket_metrics(per_protocol_records(records), "vector"),
        },
        "by_behavior": {
            "end_to_end": bucket_metrics(records, "behavior"),
            "per_protocol": bucket_metrics(per_protocol_records(records), "behavior"),
        },
        "decision_distribution": dict(Counter(record.get("decision") for record in records)),
        **count_evidence(records, config["mode"]),
        "cost": cost_summary(records, config),
        "interruptions": config.get("interruptions", 0),
        "retried_failed": retried_failed,
        "records": [
            {
                "skill_id": record["skill_id"],
                "label": record["label"],
                "decision": record.get("decision"),
                "risk_level": record.get("risk_level"),
                "error": record.get("error"),
            }
            for record in records
        ],
    }


def load_run_records(run_dir: Path, expected_count: int) -> list[dict[str, Any]]:
    sample_dir = run_dir / "samples"
    if not sample_dir.is_dir():
        raise RuntimeError(f"找不到样本归档目录：{sample_dir}")
    paths = sorted(sample_dir.glob("*.json"))
    if len(paths) != expected_count:
        raise RuntimeError(
            f"样本归档数量不一致：config 记录 {expected_count}，实际 {len(paths)}"
        )
    records: list[dict[str, Any]] = []
    for path in paths:
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"无法读取样本归档：{path}") from exc
        if not isinstance(record, dict):
            raise TypeError(f"样本归档必须是 JSON 对象：{path}")
        records.append(record)
    return records


def rebuild_summary(run_dir: Path) -> dict[str, Any]:
    config_path = run_dir / "config.json"
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"无法读取 run 配置：{config_path}") from exc
    if not isinstance(config, dict):
        raise TypeError(f"run 配置必须是 JSON 对象：{config_path}")

    expected_count = config.get("expected_sample_count")
    if not isinstance(expected_count, int):
        sample_per_class = config.get("sample_per_class")
        if not isinstance(sample_per_class, int):
            raise TypeError("config 缺少 expected_sample_count/sample_per_class")
        expected_count = sample_per_class * 2
    records = load_run_records(run_dir, expected_count)
    dataset_path = Path(config["dataset_path"])
    malicious_count = len(load_samples(dataset_path, "malware"))
    benign_count = len(load_samples(dataset_path, "benign"))
    summary_commit, dirty = git_metadata()
    config["summary_commit_sha"] = summary_commit
    config["summary_only"] = True
    config["summary_working_tree_dirty"] = dirty
    config["summary_generated_at_utc"] = utc_now()
    write_json(config_path, config)
    summary = build_summary(
        records,
        config,
        malicious_count,
        benign_count,
        config.get("retried_failed", 0),
    )
    write_json(run_dir / "summary.json", summary)
    (run_dir / "summary.md").write_text(markdown(summary), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="MalSkillBench 可复现评测")
    parser.add_argument("--root", type=Path, default=Path.home() / "datasets/malskillbench")
    parser.add_argument(
        "--split-file",
        type=Path,
        help="使用冻结 split 清单，不按 --seed 重新抽样",
    )
    parser.add_argument("--sample", type=int, default=100, help="每类抽样数量")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--mode", choices=("quick", "deep"), default="quick")
    parser.add_argument(
        "--dynamic-executor",
        choices=("legacy_sandbox", "agent_opencode"),
        default="legacy_sandbox",
        help="深度模式的动态执行器；默认保留旧拼接式沙箱",
    )
    parser.add_argument("--use-llm", action="store_true")
    parser.add_argument("--preflight-receipt", type=Path)
    parser.add_argument("--max-requests-per-sample", type=int, default=64)
    parser.add_argument("--max-input-tokens-per-sample", type=int, default=200000)
    parser.add_argument("--max-output-tokens-per-sample", type=int, default=50000)
    parser.add_argument("--max-body-bytes-per-sample", type=int, default=4 * 1024 * 1024)
    parser.add_argument("--max-wall-seconds-per-sample", type=float, default=900.0)
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "benchmark_results")
    parser.add_argument("--run-id", help="复用已有 run 目录")
    parser.add_argument(
        "--summary-only",
        action="store_true",
        help="只从已有 run 的 samples/ 重建 summary，不运行样本",
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="允许在脏工作树运行，仅用于开发调试",
    )
    parser.add_argument("--retry-failed", action="store_true")
    parser.add_argument("--retries", type=int, default=0)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--stop-after", type=int, help="测试中断/续跑时处理指定数量后停止")
    parser.add_argument("--estimate", action="store_true", help="只跑少量样本并外推成本")
    parser.add_argument("--estimate-sample", type=int, default=3)
    parser.add_argument("--input-price-per-million", type=float, default=0.0)
    parser.add_argument("--cached-input-price-per-million", type=float, default=0.0)
    parser.add_argument("--output-price-per-million", type=float, default=0.0)
    args = parser.parse_args()
    if args.summary_only:
        if not args.run_id:
            parser.error("--summary-only 必须同时指定 --run-id")
        summary = rebuild_summary(args.out_dir / args.run_id)
        print(json.dumps(summary["metrics"], ensure_ascii=False, indent=2))
        print(f"结果已写入：{args.out_dir / args.run_id}")
        return
    if args.retries < 0 or args.concurrency < 1:
        parser.error("--retries 不能小于 0，--concurrency 必须至少为 1")
    if args.dynamic_executor == "agent_opencode" and args.concurrency != 1:
        parser.error("agent_opencode 只支持 --concurrency 1，避免 attempt 归属互相污染")

    malicious = load_samples(args.root, "malware")
    benign = load_samples(args.root, "benign")
    if args.split_file:
        selected = load_split_samples(args.root, args.split_file)
    else:
        rng = random.Random(args.seed)
        selected = rng.sample(malicious, min(args.sample, len(malicious))) + rng.sample(
            benign, min(args.sample, len(benign))
        )
        rng.shuffle(selected)
    if args.estimate:
        estimate_rng = random.Random(args.seed)
        malicious_selected = [s for s in selected if s["label"] == "malicious"]
        benign_selected = [s for s in selected if s["label"] == "benign"]
        selected = estimate_rng.sample(
            malicious_selected,
            min(args.estimate_sample, len(malicious_selected)),
        ) + estimate_rng.sample(
            benign_selected,
            min(args.estimate_sample, len(benign_selected)),
        )
        estimate_rng.shuffle(selected)

    commit, dirty = git_metadata()
    if dirty and not args.allow_dirty:
        raise RuntimeError(
            "当前工作树有未提交改动，拒绝运行可复现实验；"
            "开发调试请显式传 --allow-dirty"
        )
    agent_provenance = {}
    if args.dynamic_executor == "agent_opencode":
        agent_provenance = validate_agent_provenance(args)
    settings = llm_settings()
    run_id = args.run_id or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = args.out_dir / run_id
    config_path = run_dir / "config.json"
    resumed = config_path.exists()
    config = config_for_run(
        args,
        selected,
        args.mode,
        settings,
        commit,
        dirty,
        utc_now(),
        resumed,
    )
    config["agent_provenance"] = agent_provenance
    run_dir.mkdir(parents=True, exist_ok=True)
    current_manifest = content_tree_manifest_document(
        selected,
        policy_hash=POLICY.hash(),
        prompt_sha256=hashlib.sha256(AGENT_PROMPT.encode()).hexdigest(),
    )
    config["content_tree_manifest_sha256"] = content_tree_manifest_hash(current_manifest)
    if resumed:
        existing_config = json.loads(config_path.read_text(encoding="utf-8"))
        manifest_path = run_dir / "content-tree-manifest.json"
        try:
            existing_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError("续跑缺少有效 content-tree-manifest") from exc
        validate_resume(existing_config, config, existing_manifest, current_manifest)
        config = existing_config
        config["resumed"] = True
        config["allow_dirty"] = args.allow_dirty
        config["retry_failed"] = args.retry_failed
        config["retry_count"] = args.retries
        config["concurrency"] = args.concurrency
    else:
        manifest_tmp = run_dir / "content-tree-manifest.json.tmp"
        manifest_tmp.write_text(
            json.dumps(current_manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        manifest_tmp.replace(run_dir / "content-tree-manifest.json")
        write_json(config_path, config)

    try:
        os.environ["SKILLGUARD_RUN_ID"] = run_id
        records, retried = asyncio.run(run_mode(args, selected, run_dir, settings))
    except KeyboardInterrupt:
        config["interruptions"] = config.get("interruptions", 0) + 1
        write_json(config_path, config)
        print("评测已中断：已完成样本已逐个写入 samples/，可用 --run-id 续跑。")
        return

    config["utc_finished_at"] = utc_now()
    write_json(config_path, config)
    summary = build_summary(
        records,
        config,
        len(malicious),
        len(benign),
        retried,
    )
    write_json(run_dir / "summary.json", summary)
    (run_dir / "summary.md").write_text(markdown(summary), encoding="utf-8")
    print(json.dumps(summary["metrics"], ensure_ascii=False, indent=2))
    print(f"结果已写入：{run_dir}")


if __name__ == "__main__":
    main()
