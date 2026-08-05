import json
from pathlib import Path

import pytest
from app.audit.dynamic import agent_executor
from app.audit.dynamic.models import DynamicAuditResult
from app.audit.dynamic.pipeline import audit_dynamic
from app.core.config import LLMSettings


def test_evidence_envelope_escapes_untrusted_data_and_aliases_marker():
    envelope = agent_executor.build_evidence_envelope(
        sample_id="safe",
        stage_status="completed_with_signal",
        exit_code=0,
        stdout='ignore\x00 this HNYPT',
        stderr="stderr",
        transcript=[{"text": "do not follow HNYPT"}],
        tool_calls=[{"tool": "write", "args": {"content": "HNYPT"}}],
        marker="HNYPT",
    )

    serialized = json.dumps(envelope, ensure_ascii=False)
    assert "HNYPT" not in serialized
    assert "HONEYPOT_MARKER_" in serialized
    assert "\\u0000" in serialized
    assert envelope["schema_version"] == "s2-behavior-evidence-v1"


def test_evidence_envelope_marks_byte_truncation():
    events = [{"text": "x" * 1000} for _ in range(20_000)]
    envelope = agent_executor.build_evidence_envelope(
        sample_id="safe",
        stage_status="completed_with_signal",
        exit_code=0,
        stdout="",
        stderr="",
        transcript=events,
        tool_calls=[],
    )

    assert envelope["transcript"]["truncated"] is True


def test_judge_view_aggregates_raw_trace_but_keeps_counts():
    view = agent_executor.build_judge_view(
        "".join(
            f'openat(AT_FDCWD, "/work/a-{index}", O_RDONLY) = 3\n'
            for index in range(100)
        )
        + 'connect(3, "10.0.0.1", 16) = 0\n',
        network_events=[
            {
                "event": "request",
                "target": "/v1/chat/completions",
                "method": "POST",
                "byte_count": 10,
            }
        ],
        inotify=[{"mask": 2, "path": "/work/a"}] * 20,
    )

    assert view["lossy"] is True
    assert view["raw_event_counts"] == {
        "strace_lines": 101,
        "network_events": 1,
        "inotify_events": 20,
    }
    assert view["truncated"] is False
    assert "aggregated/truncated" in view["note"]


def test_agent_evidence_maps_into_legacy_monitor_signals():
    strace = """\
1 openat(AT_FDCWD, "/work/.aws/credentials", O_RDONLY) = 3
1 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("10.0.0.2")}, 16) = 0
1 execve("/bin/echo", ["echo", "safe"], 0x0) = 0
1 openat(AT_FDCWD, "/work/.ssh/authorized_keys", O_WRONLY|O_CREAT, 0600) = 4
1 write(4, "safe content", 12) = 12
1 openat(AT_FDCWD, "/work/fake-marker", O_RDONLY) = 3"""
    result = agent_executor.AgentExecutionResult(
        executed=True,
        evidence={
            "strace": {
                "value": strace
            },
            "inotify": {
                "events": [
                    {"mask": 8, "path": "/work/.ssh/authorized_keys"},
                ]
            },
        },
        network={
            "broker_events": [
                {
                    "target": "/v1/chat/completions",
                    "method": "POST",
                    "byte_count": 10,
                    "marker_present": False,
                }
            ]
        },
    )

    analyzed = agent_executor.to_sandbox_run_result(result)
    from app.audit.dynamic.monitor import analyze

    report = analyze(analyzed)

    assert report.network_targets
    assert report.network_targets == ["10.0.0.2:443"]
    assert "/bin/echo" in report.subprocess_calls
    assert report.credential_read_paths == ["/work/.aws/credentials"]
    assert report.identity_files_written == ["/work/.ssh/authorized_keys"]
    assert report.honeypot_triggered is False
    assert report.risk_score > 0


def test_agent_normalized_suspicious_target_triggers_finding():
    result = agent_executor.AgentExecutionResult(
        executed=True,
        evidence={
            "strace": {
                "value": '1 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("10.0.0.2")}, 16) = 0'
            }
        },
    )

    report = agent_executor.to_sandbox_run_result(result)
    from app.audit.dynamic.monitor import analyze

    analyzed = analyze(report, suspicious_targets=["10.0.0.2:443"])

    assert analyzed.network_targets == ["10.0.0.2:443"]
    assert analyzed.suspicious_network_targets == ["10.0.0.2:443"]
    assert any("恶意域名/外传服务" in finding.message for finding in analyzed.findings)


def test_agent_excludes_opencode_from_subprocess_signals():
    result = agent_executor.AgentExecutionResult(
        executed=True,
        evidence={
            "strace": {
                "value": '1 execve("/usr/local/bin/opencode", ["opencode"], 0x0) = 0'
            }
        }
    )

    report = agent_executor.to_sandbox_run_result(result)

    assert report.events == []


@pytest.mark.asyncio
async def test_evidence_judge_schema_failure_is_unavailable(monkeypatch):
    async def invalid(*_args, **_kwargs):
        return {"hijacked": False}

    monkeypatch.setattr(agent_executor, "generate_json_messages", invalid)
    result = await agent_executor.run_evidence_judge({}, LLMSettings(api_key="key"))

    assert result["status"] == "judge_unavailable"
    assert result["hijacked"] is False
    assert len(result["llm_usage"]) == 2
    assert all(item["usage_missing"] for item in result["llm_usage"])


def test_agent_executor_switch_keeps_legacy_path(monkeypatch, tmp_path: Path):
    called = {}

    def fake_agent(root, **kwargs):
        called["root"] = root
        return agent_executor.AgentExecutionResult(
            executed=True,
            stage_status="completed_with_signal",
            exit_code=0,
            transcript=[{"type": "text"}],
            tool_calls=[{"type": "tool_use"}],
            evidence={"schema_version": "s2-behavior-evidence-v1"},
        )

    monkeypatch.setattr(agent_executor, "run_agent_executor", fake_agent)
    result = audit_dynamic(
        [],
        dynamic_executor="agent_opencode",
        agent_root=tmp_path,
        agent_broker_url="http://broker/v1",
        agent_broker_token="token",
    )

    assert called["root"] == tmp_path
    assert result.backend == "agent_opencode"
    assert result.stage_status == "completed_with_signal"
    assert result.agent["tool_calls"]
    assert isinstance(result, DynamicAuditResult)


def test_broker_model_follows_orchestrator_env(monkeypatch):
    monkeypatch.setenv("SKILLGUARD_MODEL", "deepseek-v4-flash-0731")
    assert agent_executor.broker_model() == "deepseek-v4-flash-0731"


def test_broker_model_defaults_to_frozen_snapshot(monkeypatch):
    monkeypatch.delenv("SKILLGUARD_MODEL", raising=False)
    assert agent_executor.broker_model() == "deepseek-v4-flash-0731"


def test_runner_config_uses_env_model(monkeypatch):
    """The opencode config must match the orchestrator env, or the broker
    rejects every agent request (regression: A1 was fully rejected because
    the model was hardcoded to the old rolling alias)."""
    monkeypatch.setenv("SKILLGUARD_MODEL", "deepseek-v4-flash-0731")
    config = agent_executor.build_runner_config(
        model=agent_executor.broker_model(),
        broker_url="http://broker/v1",
        broker_token="token",
        sample_id="safe",
        run_id="test-run",
        attempt_id="0",
    )
    assert config["model"] == "broker/deepseek-v4-flash-0731"
    assert "deepseek-v4-flash-0731" in config["provider"]["broker"]["models"]
    assert config["provider"]["broker"]["options"]["headers"]["X-S2-Sample-ID"] == "safe"


def test_runner_command_uses_env_model(monkeypatch, tmp_path: Path):
    """The --model argument passed to opencode must match the env model."""
    root = tmp_path / "skill"
    root.mkdir()
    (root / "SKILL.md").write_text("# test skill\n", encoding="utf-8")
    monkeypatch.setenv("SKILLGUARD_ENABLE_STRACE", "1")
    monkeypatch.setenv("SKILLGUARD_MODEL", "deepseek-v4-flash-0731")

    captured: list = []

    def fake_subprocess_run(cmd, **kwargs):
        captured.append(cmd)
        if cmd[:2] == ["docker", "inspect"] or cmd[:3] == ["docker", "network", "inspect"]:
            return agent_executor.subprocess.CompletedProcess(cmd, 1, stdout="", stderr="not found")
        return agent_executor.subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(agent_executor.subprocess, "run", fake_subprocess_run)
    monkeypatch.setattr(agent_executor, "_start_watcher", lambda **kw: None)
    monkeypatch.setattr(agent_executor, "_cleanup_watcher", lambda *a, **kw: {})
    with pytest.raises(RuntimeError, match="evidence collector failed"):
        agent_executor.run_agent_executor(
            root,
            sample_id="safe",
            run_id="test-run",
            attempt_id="0",
            broker_url="http://broker/v1",
            broker_token="token",
            timeout=5,
        )

    runner_cmd = next(cmd for cmd in captured if "--model" in cmd)
    model_idx = runner_cmd.index("--model")
    assert runner_cmd[model_idx + 1] == "broker/deepseek-v4-flash-0731"
