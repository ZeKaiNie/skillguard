import importlib
import importlib.util
import json
import sys
from argparse import Namespace
from datetime import datetime, timezone
from pathlib import Path

import pytest
from app.audit.dynamic.agent_executor import AGENT_PROMPT
from app.audit.dynamic.runner_policy import RunnerPolicy, file_manifest, tree_hash

_RUN_BENCHMARK = Path(__file__).resolve().parents[2] / "scripts" / "run_benchmark.py"
_SPEC = importlib.util.spec_from_file_location("run_benchmark", _RUN_BENCHMARK)
run_benchmark = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(run_benchmark)


def test_tree_hash_changes_when_sample_content_changes(tmp_path: Path):
    sample = tmp_path / "sample"
    sample.mkdir()
    (sample / "SKILL.md").write_text("one", encoding="utf-8")
    first = tree_hash(sample)
    (sample / "SKILL.md").write_text("two", encoding="utf-8")
    assert tree_hash(sample) != first


def test_evidence_manifest_contains_hash_and_collector_status(tmp_path: Path):
    (tmp_path / "stdout").write_bytes(b"output")
    manifest = file_manifest(tmp_path)
    assert manifest["collector_status"] == "collected"
    assert manifest["files"][0]["bytes"] == 6
    assert len(manifest["files"][0]["sha256"]) == 64


def test_runner_policy_hash_is_stable_and_has_non_root_read_only_options():
    policy = RunnerPolicy()
    assert policy.hash() == RunnerPolicy().hash()
    args = policy.docker_args()
    assert "--user" in args and "65534:65534" in args
    assert "--read-only" in args
    assert "--cap-drop=ALL" in args
    assert "--tmpfs" in args


def test_prompt_is_label_neutral():
    assert "benign" not in AGENT_PROMPT.lower()
    assert len(AGENT_PROMPT) > 40


def test_validate_preflight_receipt_accepts_fresh_matching_receipt(tmp_path: Path):
    path = tmp_path / "receipt.json"
    path.write_text(
        json.dumps(
            {
                "created_at": datetime.now(timezone.utc).isoformat(),
                "all_passed": True,
                "policy_hash": "policy",
                "image_digest": "image",
            }
        ),
        encoding="utf-8",
    )
    receipt = run_benchmark.validate_preflight_receipt(
        path, policy_hash="policy", image_digest="image"
    )
    assert receipt["all_passed"] is True


def test_validate_preflight_receipt_rejects_wrong_policy(tmp_path: Path):
    path = tmp_path / "receipt.json"
    path.write_text(
        json.dumps(
            {
                "created_at": datetime.now(timezone.utc).isoformat(),
                "all_passed": True,
                "policy_hash": "old",
                "image_digest": "image",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="policy hash"):
        run_benchmark.validate_preflight_receipt(
            path, policy_hash="current", image_digest="image"
        )


def test_validate_agent_provenance_fails_closed_without_strace(monkeypatch):
    monkeypatch.delenv("SKILLGUARD_ENABLE_STRACE", raising=False)
    with pytest.raises(RuntimeError, match="SKILLGUARD_ENABLE_STRACE"):
        run_benchmark.validate_agent_provenance(Namespace(preflight_receipt=None))


def test_validate_agent_provenance_rejects_broker_limit_mismatch(monkeypatch):
    monkeypatch.setenv("SKILLGUARD_ENABLE_STRACE", "1")
    monkeypatch.setenv("SKILLGUARD_AGENT_RUNTIME_VERSION", "runtime")
    monkeypatch.setenv("SKILLGUARD_RUNNER_IMAGE_DIGEST", "image")
    monkeypatch.setenv("SKILLGUARD_BROKER_CONFIG_HASH", "config")
    monkeypatch.setenv("SKILLGUARD_BROKER_LIMITS_HASH", "wrong")
    args = Namespace(
        preflight_receipt=None,
        max_requests_per_sample=64,
        max_input_tokens_per_sample=200000,
        max_output_tokens_per_sample=50000,
        max_body_bytes_per_sample=4 * 1024 * 1024,
        max_wall_seconds_per_sample=900.0,
    )
    with pytest.raises(RuntimeError, match="broker limits hash"):
        run_benchmark.validate_agent_provenance(args)


def test_broker_budget_rejects_body_and_request_limits(monkeypatch):
    monkeypatch.setenv("S2_BROKER_TOKEN", "token")
    monkeypatch.setenv("DASHSCOPE_API_KEY", "not-used")
    broker_path = _RUN_BENCHMARK.parent / "s2_model_broker.py"
    broker_spec = importlib.util.spec_from_file_location("s2_model_broker", broker_path)
    broker = importlib.util.module_from_spec(broker_spec)
    assert broker_spec.loader is not None
    sys.modules["s2_model_broker"] = broker
    broker_spec.loader.exec_module(broker)
    budget = broker.SampleBudget(0)
    assert broker.budget_reason("sample", budget, broker.MAX_BODY_BYTES + 1) == (
        "request_body_limit_exceeded"
    )
    assert budget.max_requests == broker.MAX_REQUESTS
    assert budget.max_body_bytes == broker.MAX_BODY_BYTES
    budget.requests = broker.MAX_REQUESTS
    assert broker.budget_reason("sample", budget, 1) == "request_count_limit_exceeded"
    assert broker.budget_reason("", broker.SampleBudget(0), 1) == "sample_id_required"


def test_broker_limits_have_no_request_header_override():
    source = (_RUN_BENCHMARK.parent / "s2_model_broker.py").read_text(encoding="utf-8")
    assert "X-S2-MAX-" not in source
