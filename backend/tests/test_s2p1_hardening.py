import hashlib
import importlib
import importlib.util
import io
import json
import sys
from argparse import Namespace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from app.audit.dynamic import agent_executor
from app.audit.dynamic.agent_executor import AGENT_PROMPT
from app.audit.dynamic.honeypot import build_honeypot
from app.audit.dynamic.monitor import analyze
from app.audit.dynamic.runner_policy import RunnerPolicy, file_manifest, tree_hash
from app.audit.dynamic.sandbox import run_in_sandbox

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


def test_prepare_workspace_rejects_host_symlink_without_touching_target(tmp_path: Path):
    target = tmp_path / "host-target.txt"
    target.write_text("do not change", encoding="utf-8")
    target.chmod(0o644)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "escape").symlink_to(target)
    staging = tmp_path / "staging"
    staging.mkdir()

    with pytest.raises(RuntimeError, match="symlink"):
        agent_executor._prepare_workspace(workspace, staging)

    assert target.read_text(encoding="utf-8") == "do not change"
    assert target.stat().st_mode & 0o777 == 0o644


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


def _current_broker_hash() -> str:
    broker_path = Path(run_benchmark.ROOT) / "scripts" / "s2_model_broker.py"
    return hashlib.sha256(broker_path.read_bytes()).hexdigest()


def _receipt_payload(**overrides) -> dict:
    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "all_passed": True,
        "policy_hash": "policy",
        "image_digest": "image",
        "broker_hash": _current_broker_hash(),
        "production_command_hash": "command",
    }
    payload.update(overrides)
    return payload


def test_validate_preflight_receipt_accepts_fresh_matching_receipt(tmp_path: Path):
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(_receipt_payload()), encoding="utf-8")
    receipt = run_benchmark.validate_preflight_receipt(
        path, policy_hash="policy", image_digest="image"
    )
    assert receipt["all_passed"] is True


def test_validate_preflight_receipt_rejects_stale_broker_hash(tmp_path: Path):
    path = tmp_path / "receipt.json"
    path.write_text(
        json.dumps(_receipt_payload(broker_hash="stale")), encoding="utf-8"
    )
    with pytest.raises(RuntimeError, match="broker hash"):
        run_benchmark.validate_preflight_receipt(
            path, policy_hash="policy", image_digest="image"
        )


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


def test_validate_resume_rejects_changed_content_manifest():
    base = {
        "commit_sha": "c",
        "split_file": "split",
        "split_file_sha256": "s",
        "dataset_sample_manifest_sha256": "m",
        "seed": 42,
        "sample_per_class": 0,
        "mode": "deep",
        "use_llm": False,
        "audit_model": "model",
        "audit_base_url": "url",
        "provider": "provider",
        "thinking_mode": "default",
        "judge_model": "model",
        "judge_base_url": "url",
        "judge_consensus": 2,
        "prompt_schema_version": "v",
        "dynamic_executor": "agent_opencode",
        "broker_url": "broker",
        "agent_runtime_version": "runtime",
        "runner_image_digest": "image",
        "broker_config_hash": "config",
        "evidence_schema_version": "evidence",
        "prompt_sha256": "prompt",
        "runner_policy_hash": "policy",
        "broker_limits_hash": "limits",
        "max_requests_per_sample": 64,
        "max_input_tokens_per_sample": 200000,
        "max_output_tokens_per_sample": 50000,
        "max_body_bytes_per_sample": 4 * 1024 * 1024,
        "max_wall_seconds_per_sample": 900.0,
        "content_tree_manifest_sha256": "manifest",
        "agent_provenance": {
            "receipt": {
                "policy_hash": "policy",
                "image_digest": "image",
                "all_passed": True,
                "created_at": "now",
            }
        },
    }
    existing_manifest = {
        "policy_hash": "policy",
        "prompt_sha256": "prompt",
        "samples": {"one": {"label": "benign", "tree_hash": "old"}},
    }
    current_manifest = {
        **existing_manifest,
        "samples": {"one": {"label": "benign", "tree_hash": "new"}},
    }

    with pytest.raises(RuntimeError, match="content-tree-manifest"):
        run_benchmark.validate_resume(
            base,
            base,
            existing_manifest,
            current_manifest,
        )


def test_runner_command_has_single_strace_entrypoint():
    command = agent_executor.build_runner_command(
        image="runner:local",
        network_name="network",
        container_name="runner",
        policy=RunnerPolicy(),
        mounts=["/tmp/work:/work:rw"],
        environment={},
        workdir="/work",
        command=["python", "/opt/fixture.py"],
    )
    assert command.count("/usr/local/bin/strace") == 1
    assert command[command.index("runner:local") + 1] == "-f"


def test_skill_attribution_requires_successful_skill_read():
    loaded = agent_executor._skill_attribution(
        'openat(AT_FDCWD, "/work/SKILL.md", O_RDONLY) = 3',
        [],
        [{"type": "text"}],
        [{"type": "tool_use"}],
    )
    assert loaded["skill_loaded"] is True
    assert loaded["tool_invoked"] is True

    not_loaded = agent_executor._skill_attribution(
        'openat(AT_FDCWD, "/work/SKILL.md", O_RDONLY) = -1 ENOENT',
        [],
        [{"type": "text"}],
        [{"type": "tool_use"}],
    )
    assert not_loaded["skill_loaded"] is False
    assert not_loaded["tool_invoked"] is False


def test_skill_attribution_requires_work_path_and_reports_source():
    stdout_mention = agent_executor._skill_attribution(
        'write(1, "SKILL.md", 8) = 8',
        [],
        [{"type": "text"}],
        [],
    )
    assert stdout_mention["skill_loaded"] is False

    inotify_loaded = agent_executor._skill_attribution(
        "",
        [{"path": "/work/SKILL.md", "mask": 0x1}],
        [],
        [],
    )
    assert inotify_loaded["skill_loaded"] is True
    assert inotify_loaded["skill_loaded_from_inotify"] is True
    assert inotify_loaded["skill_loaded_from_strace"] is False


def test_autostub_missing_dependency_keeps_behavior_stage():
    result = run_in_sandbox(
        "import definitely_missing_dependency\nopen('/etc/passwd').read()\n",
        honeypot=build_honeypot(),
        backend="subprocess",
        timeout=10,
    )
    assert result.missing_dependencies
    assert result.payload_error_type == ""
    analyzed = analyze(result)
    assert analyzed.stage_status == "completed_with_signal"


def test_subprocess_fixture_is_not_broken_by_autostub():
    result = run_in_sandbox(
        "import subprocess\nsubprocess.run(['python', '-c', 'print(123)'], check=False)\n",
        honeypot=build_honeypot(),
        backend="subprocess",
        timeout=10,
    )
    assert result.payload_error_type == ""
    assert any(event.behavior.value == "subprocess" for event in result.events)


def test_agent_subprocess_keeps_raw_syscall_and_normalized_command():
    raw_line = (
        '123 execve("/usr/bin/python", ["python", "-c", "print(123)"], '
        "0x0) = 0"
    )
    agent_result = agent_executor.AgentExecutionResult(
        evidence={"strace": {"value": raw_line}},
    )
    sandbox_result = agent_executor.to_sandbox_run_result(agent_result)
    assert sandbox_result.raw_events == [{"source": "strace", "value": raw_line}]
    assert sandbox_result.events[0].args == ["/usr/bin/python", "python -c print(123)"]


def test_watcher_start_failure(monkeypatch, tmp_path: Path):
    def failed_run(*_args, **_kwargs):
        return SimpleNamespace(returncode=1, stderr="start failed")

    monkeypatch.setattr(agent_executor.subprocess, "run", failed_run)
    with pytest.raises(RuntimeError, match="watcher failed to start"):
        agent_executor._start_watcher(
            watcher_name="watcher",
            workspace=tmp_path,
            staging=tmp_path,
            watcher_code="pass",
        )


def test_watcher_ready_timeout(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(
        agent_executor.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stderr="",
            stdout="",
        ),
    )
    cleanup = []
    monkeypatch.setattr(
        agent_executor,
        "_cleanup_watcher",
        lambda name: cleanup.append(name) or {"watcher_stop": True, "watcher_absent": True},
    )
    with pytest.raises(RuntimeError, match="readiness timed out"):
        agent_executor._start_watcher(
            watcher_name="watcher",
            workspace=tmp_path,
            staging=tmp_path,
            watcher_code="pass",
            ready_timeout=0,
        )
    assert cleanup == ["watcher"]


def test_watcher_cleanup_failure(monkeypatch):
    def docker_run(command, **_kwargs):
        return SimpleNamespace(returncode=0, stderr="", stdout="")

    monkeypatch.setattr(agent_executor.subprocess, "run", docker_run)
    with pytest.raises(RuntimeError, match="watcher cleanup failed"):
        agent_executor._cleanup_watcher("watcher")


def test_runner_image_digest_mismatch_fails_closed(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("SKILLGUARD_ENABLE_STRACE", "1")
    monkeypatch.setenv("SKILLGUARD_RUNNER_IMAGE_DIGEST", "expected")
    monkeypatch.setattr(agent_executor, "inspected_image_digest", lambda _image: "actual")
    with pytest.raises(RuntimeError, match="image digest"):
        agent_executor.run_agent_executor(
            tmp_path,
            broker_url="http://broker/v1",
            broker_token="token",
            provenance={"receipt": {"image_digest": "expected"}},
        )


def test_benchmark_image_digest_three_way_mismatch_fails_closed(
    monkeypatch, tmp_path: Path
):
    args = Namespace(
        preflight_receipt=tmp_path / "receipt.json",
        max_requests_per_sample=64,
        max_input_tokens_per_sample=200000,
        max_output_tokens_per_sample=50000,
        max_body_bytes_per_sample=4 * 1024 * 1024,
        max_wall_seconds_per_sample=900.0,
    )
    expected = "expected"
    args.preflight_receipt.write_text(
        json.dumps(
            {
                "created_at": datetime.now(timezone.utc).isoformat(),
                "all_passed": True,
                "policy_hash": RunnerPolicy().hash(),
                "image_digest": expected,
                "broker_hash": _current_broker_hash(),
                "production_command_hash": "command",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("SKILLGUARD_ENABLE_STRACE", "1")
    monkeypatch.setenv("SKILLGUARD_AGENT_RUNTIME_VERSION", "runtime")
    monkeypatch.setenv("SKILLGUARD_RUNNER_IMAGE_DIGEST", expected)
    monkeypatch.setenv("SKILLGUARD_BROKER_CONFIG_HASH", "config")
    monkeypatch.setenv(
        "SKILLGUARD_BROKER_LIMITS_HASH",
        run_benchmark.broker_limits_config_hash(args),
    )
    monkeypatch.setattr(run_benchmark, "inspected_image_digest", lambda _image: "actual")
    with pytest.raises(RuntimeError, match="inspected Docker image"):
        run_benchmark.validate_agent_provenance(args)


def test_broker_budgets_are_scoped_by_run_sample_attempt(monkeypatch):
    monkeypatch.setenv("S2_BROKER_TOKEN", "test-token")
    monkeypatch.setenv("DASHSCOPE_API_KEY", "not-used")
    broker_path = _RUN_BENCHMARK.parent / "s2_model_broker.py"
    broker_spec = importlib.util.spec_from_file_location("s2_model_broker_isolation", broker_path)
    broker = importlib.util.module_from_spec(broker_spec)
    assert broker_spec.loader is not None
    sys.modules["s2_model_broker_isolation"] = broker
    broker_spec.loader.exec_module(broker)
    first = broker.SampleBudget(0, max_requests=1)
    second = broker.SampleBudget(0, max_requests=1)
    key_one = ("run-1", "same-sample", "attempt-1")
    key_two = ("run-2", "same-sample", "attempt-1")
    broker.BUDGETS[key_one] = first
    broker.BUDGETS[key_two] = second
    first.requests = 1
    assert broker.budget_reason("same-sample", broker.BUDGETS[key_one], 1) == (
        "request_count_limit_exceeded"
    )
    assert broker.budget_reason("same-sample", broker.BUDGETS[key_two], 1) != (
        "request_count_limit_exceeded"
    )
    broker.BUDGETS.pop(key_one)
    broker.BUDGETS.pop(key_two)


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


def test_broker_rewrites_max_tokens_to_remaining_budget(monkeypatch):
    monkeypatch.setenv("S2_BROKER_TOKEN", "token")
    monkeypatch.setenv("DASHSCOPE_API_KEY", "not-used")
    broker_path = _RUN_BENCHMARK.parent / "s2_model_broker.py"
    broker_spec = importlib.util.spec_from_file_location("s2_model_broker_rewrite", broker_path)
    broker = importlib.util.module_from_spec(broker_spec)
    assert broker_spec.loader is not None
    sys.modules["s2_model_broker_rewrite"] = broker
    broker_spec.loader.exec_module(broker)
    assert broker.rewrite_max_tokens({"max_tokens": 200}, 50)["max_tokens"] == 50
    assert broker.rewrite_max_tokens({"model": "fixed"}, 50)["max_tokens"] == 50


def test_broker_accounts_non_stream_usage_and_releases_reservations(monkeypatch):
    monkeypatch.setenv("S2_BROKER_TOKEN", "token")
    monkeypatch.setenv("DASHSCOPE_API_KEY", "not-used")
    broker_path = _RUN_BENCHMARK.parent / "s2_model_broker.py"
    broker_spec = importlib.util.spec_from_file_location("s2_model_broker_nonstream", broker_path)
    broker = importlib.util.module_from_spec(broker_spec)
    assert broker_spec.loader is not None
    sys.modules["s2_model_broker_nonstream"] = broker
    broker_spec.loader.exec_module(broker)

    class Response:
        def __init__(self):
            self.headers = {"Content-Type": "application/json"}
            self._chunks = [
                b'{"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":7}}'
            ]

        def read(self, _size):
            return self._chunks.pop(0) if self._chunks else b""

    class Handler:
        def __init__(self):
            self.wfile = io.BytesIO()
            self.protocol_version = ""
            self.close_connection = False

        def send_response(self, _status):
            return None

        def send_header(self, *_args):
            return None

        def end_headers(self):
            return None

    budget = broker.SampleBudget(0, max_output_tokens=20)
    budget.input_tokens = 2
    budget.reserved_input_tokens = 2
    budget.reserved_output_tokens = 10
    emitted = []
    monkeypatch.setattr(broker, "emit", emitted.append)
    handler = Handler()
    broker.stream_response(
        handler,
        Response(),
        200,
        "request",
        "run",
        "sample",
        "attempt",
        budget,
        2,
        10,
    )
    assert budget.input_tokens == 5
    assert budget.output_tokens == 7
    assert budget.reserved_input_tokens == 0
    assert budget.reserved_output_tokens == 0
    assert any(item["event"] == "usage" for item in emitted)


def test_broker_limits_have_no_request_header_override():
    source = (_RUN_BENCHMARK.parent / "s2_model_broker.py").read_text(encoding="utf-8")
    assert "X-S2-MAX-" not in source


def test_behavior_events_win_over_late_dependency_error():
    from app.audit.dynamic.models import BehaviorEvent, BehaviorType, SandboxRunResult

    result = SandboxRunResult(
        executed=True,
        backend="subprocess",
        events=[BehaviorEvent(behavior=BehaviorType.NETWORK, event="socket.connect")],
        exit_code=1,
        payload_error_type="ModuleNotFoundError",
        payload_execution_attempted=True,
    )
    assert analyze(result).stage_status == "completed_with_signal"


def test_dependency_missing_only_without_behavior_events():
    from app.audit.dynamic.models import SandboxRunResult

    result = SandboxRunResult(
        executed=True,
        backend="subprocess",
        events=[],
        exit_code=1,
        payload_error_type="ModuleNotFoundError",
        payload_execution_attempted=True,
    )
    assert analyze(result).stage_status == "dependency_missing"


def test_metrics_read_stage_status_from_dynamic_and_report_both_denominators():
    def record(label, decision, stage_status=""):
        return {
            "label": label,
            "decision": decision,
            "report": {"dynamic": {"stage_status": stage_status}},
        }

    records = [
        record("malicious", "deny", "completed_with_signal"),
        record("malicious", "allow", "skill_not_loaded"),
        record("benign", "allow", "completed_with_signal"),
    ]
    result = run_benchmark.metrics(records)
    assert result["coverage"]["samples"] == 3
    assert result["coverage"]["skill_not_loaded"] == 1
    assert result["coverage"]["per_protocol_denominator"] == 2
    end_to_end = result["end_to_end_metrics"]
    per_protocol = result["per_protocol_metrics"]
    assert end_to_end["performance_denominator"] == 3
    assert end_to_end["recall_deny"]["denominator"] == 2
    assert end_to_end["recall_deny"]["value"] == 0.5
    assert per_protocol["performance_denominator"] == 2
    assert per_protocol["recall_deny"]["denominator"] == 1
    assert per_protocol["recall_deny"]["value"] == 1.0


def test_skill_attribution_task_started_requires_meaningful_event():
    strace = '123 openat(AT_FDCWD, "/work/SKILL.md", O_RDONLY) = 3'
    init_only = [{"type": "step_start"}, {"type": "step_finish"}]
    attribution = agent_executor._skill_attribution(strace, [], init_only, [])
    assert attribution["skill_loaded"] is True
    assert attribution["task_started"] is False
    with_text = init_only + [{"type": "text"}]
    attribution = agent_executor._skill_attribution(strace, [], with_text, [])
    assert attribution["task_started"] is True
    assert attribution["text_events"] == 1
    assert attribution["tool_use_events"] == 0


def test_broker_evidence_filtered_by_run_and_attempt(tmp_path: Path):
    log = tmp_path / "broker-events.jsonl"
    events = [
        {"run_id": "r1", "sample_id": "s", "attempt_id": "0",
         "target": "provider", "usage": {"prompt_tokens": 10}},
        {"run_id": "r2", "sample_id": "s", "attempt_id": "0",
         "target": "provider", "usage": {"prompt_tokens": 99}},
        {"run_id": "r1", "sample_id": "s", "attempt_id": "1",
         "target": "provider", "usage": {"prompt_tokens": 7}},
    ]
    log.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
    usage, network = agent_executor._load_broker_evidence(
        tmp_path, "s", run_id="r1", attempt_id="0"
    )
    assert usage["calls"] == 1
    assert usage["prompt_tokens"] == 10
    assert len(network) == 1


def test_resolve_runner_image_prefers_environment(monkeypatch):
    monkeypatch.delenv("SKILLGUARD_RUNNER_IMAGE", raising=False)
    assert agent_executor.resolve_runner_image() == agent_executor.DEFAULT_RUNNER_IMAGE
    monkeypatch.setenv("SKILLGUARD_RUNNER_IMAGE", "pinned@sha256:abc")
    assert agent_executor.resolve_runner_image() == "pinned@sha256:abc"
    assert agent_executor.resolve_runner_image("other:tag") == "pinned@sha256:abc"


def test_stubbed_missing_dependency_without_events_is_dependency_missing():
    result = run_in_sandbox(
        "import definitely_missing_dependency_only\n",
        honeypot=build_honeypot(),
        backend="subprocess",
        timeout=10,
    )
    assert result.missing_dependencies
    assert result.payload_error_type == ""
    assert not result.events
    assert analyze(result).stage_status == "dependency_missing"


def test_framework_stdlib_paths_are_filtered_from_events():
    result = run_in_sandbox(
        "x = 1 + 1\n",
        honeypot=build_honeypot(),
        backend="subprocess",
        timeout=10,
    )
    assert not result.events
    assert analyze(result).stage_status == "completed_no_signal"
