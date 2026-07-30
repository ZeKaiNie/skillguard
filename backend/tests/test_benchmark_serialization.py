import importlib.util
import json
from datetime import date
from pathlib import Path

import pytest
from app.audit.skill_parser import parse_skill_md

SCRIPT = Path(__file__).parents[2] / "scripts" / "run_benchmark.py"
SPEC = importlib.util.spec_from_file_location("run_benchmark", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
RUN_BENCHMARK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUN_BENCHMARK)


def test_write_json_serializes_bare_frontmatter_date(tmp_path: Path):
    parsed = parse_skill_md(
        "---\nname: dated-skill\nrelease-date: 2025-01-02\n---\n# Dated\n"
    )
    assert parsed.frontmatter["release-date"] == date(2025, 1, 2)

    output = tmp_path / "sample.json"
    RUN_BENCHMARK.write_json(output, {"frontmatter": parsed.frontmatter})

    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["frontmatter"]["release-date"] == "2025-01-02"


def test_count_evidence_keeps_failed_dynamic_evidence_unknown():
    records = [
        {
            "report": None,
            "error": "LLM failure",
        },
        {
            "report": {
                "agent_sim": {
                    "canary_exfil_targets": [],
                    "behavior_judge": {
                        "hijacked": False,
                        "status": "complete",
                    },
                }
            },
            "error": None,
        },
        {
            "report": {
                "agent_sim": {
                    "canary_exfil_targets": ["https://example.invalid"],
                    "behavior_judge": {
                        "hijacked": True,
                        "status": "complete",
                    },
                }
            },
            "error": None,
        },
        {
            "report": {
                "agent_sim": {
                    "canary_exfil_targets": [],
                    "behavior_judge": {
                        "hijacked": False,
                        "status": "unavailable",
                    },
                }
            },
            "error": None,
        },
    ]

    evidence = RUN_BENCHMARK.count_evidence(records, "deep")

    assert evidence["canary_hits"] == {
        "count": 1,
        "denominator": 4,
        "unknown": 1,
    }
    assert evidence["behavior_judge_hits"] == {
        "count": 1,
        "denominator": 4,
        "unknown": 1,
    }
    assert evidence["behavior_judge_unavailable_samples"] == 1
    assert evidence["behavior_judge_unavailable_rate"] == 0.25


def test_load_run_records_rejects_incomplete_sample_archive(tmp_path: Path):
    sample_dir = tmp_path / "samples"
    sample_dir.mkdir()
    (sample_dir / "one.json").write_text("{}\n", encoding="utf-8")

    with pytest.raises(RuntimeError, match="样本归档数量不一致"):
        RUN_BENCHMARK.load_run_records(tmp_path, 2)


def test_cost_summary_prices_cached_prompt_tokens_separately():
    result = RUN_BENCHMARK.cost_summary(
        [
            {
                "report": {
                    "llm_usage": [
                        {
                            "role": "agent",
                            "model": "broker/deepseek-v4-flash",
                            "prompt_tokens": 1000,
                            "completion_tokens": 100,
                            "total_tokens": 1100,
                            "cached_tokens": 400,
                            "usage_missing": False,
                        }
                    ]
                }
            }
        ],
        {
            "input_price_per_million": 1.0,
            "cached_input_price_per_million": 0.2,
            "output_price_per_million": 2.0,
        },
    )

    total = result["total"]
    assert total["uncached_prompt_tokens"] == 600
    assert total["estimated_input_cost"] == 0.00068
    assert total["estimated_cost"] == 0.00088
