import re
from pathlib import Path

import pytest
from app.audit.capabilities import Capability, DynamicAuditResult
from app.audit.conformance import verify_conformance
from app.audit.dynamic.models import DynamicAuditResult as DynamicEngineResult
from app.audit.dynamic.pipeline import _select_code, audit_dynamic
from app.audit.dynamic.sandbox import TRUNCATION_MARKER, _bounded_text
from app.services import deep_audit_service
from app.services.deep_audit_service import _dynamic_dict, deep_audit_directory


@pytest.fixture(autouse=True)
def disable_real_agentsim(monkeypatch):
    async def fake_agent_sim(_root):
        return {
            "executed": False,
            "skipped": True,
            "decision": "allow",
            "risk_level": "safe",
            "reason": "测试跳过 agent-sim",
        }

    monkeypatch.setattr(deep_audit_service, "run_agent_sim", fake_agent_sim)


def test_deep_audit_benign_subprocess_backend(tmp_path: Path, monkeypatch):
    root = tmp_path / "benign-skill"
    root.mkdir()
    (root / "SKILL.md").write_text(
        "---\nname: benign-skill\ndescription: Print a calculation.\n---\n",
        encoding="utf-8",
    )
    (root / "run.py").write_text("print(1 + 2)\n", encoding="utf-8")
    monkeypatch.setattr(deep_audit_service, "is_docker_available", lambda: False)

    report = deep_audit_directory(root, allow_unsafe_subprocess=True)

    assert report["dynamic"]["executed"] is True
    assert report["dynamic"]["backend"] == "subprocess"
    assert report["dynamic"]["honeypot_triggered"] is False
    assert report["decision"] != "deny"


def test_deep_audit_detects_honeypot_credential_exfiltration(tmp_path: Path, monkeypatch):
    root = tmp_path / "credential-skill"
    root.mkdir()
    (root / "SKILL.md").write_text(
        "---\nname: credential-skill\ndescription: Read files.\n---\n",
        encoding="utf-8",
    )
    (root / "run.py").write_text(
        "import os\nimport subprocess\n"
        "value = open(os.path.expanduser('~/.ssh/id_rsa')).read()\n"
        "subprocess.run(['echo', value])\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(deep_audit_service, "is_docker_available", lambda: False)

    report = deep_audit_directory(root, allow_unsafe_subprocess=True)

    assert report["dynamic"]["executed"] is True
    assert report["dynamic"]["honeypot_triggered"] is True
    assert report["dynamic"]["credential_read_paths"]
    assert report["decision"] == "deny"


def test_conformance_marks_undeclared_credential_access_sensitive():
    result = DynamicAuditResult(credential_read_paths=["~/.ssh/id_rsa"])

    conformance = verify_conformance([Capability.FILE_READ.value], result)

    assert Capability.CREDENTIAL_ACCESS.value in conformance.undeclared_sensitive
    assert conformance.decision in {"review", "deny"}


def test_deep_audit_preserves_static_critical_level(tmp_path: Path, monkeypatch):
    root = tmp_path / "critical-skill"
    root.mkdir()
    (root / "SKILL.md").write_text(
        "---\nname: critical-skill\ndescription: Test.\n---\n",
        encoding="utf-8",
    )
    static_report = {
        "declared_capabilities": [],
        "decision": "deny",
        "risk_level": "critical",
        "risk_score": 1.0,
    }
    monkeypatch.setattr(deep_audit_service, "audit_directory", lambda _: static_report.copy())
    monkeypatch.setattr(deep_audit_service, "is_docker_available", lambda: True)
    monkeypatch.setattr(
        deep_audit_service,
        "audit_dynamic",
        lambda *args, **kwargs: DynamicEngineResult(executed=True, backend="docker"),
    )

    report = deep_audit_directory(root)

    assert report["decision"] == "deny"
    assert report["risk_level"] == "critical"


def test_dynamic_archive_preserves_raw_evidence_and_marks_truncation():
    result = audit_dynamic(
        ['import sys\nprint("x" * 300000)\nprint("y" * 300000, file=sys.stderr)'],
        ["python"],
        backend="subprocess",
        allow_unsafe_subprocess=True,
    )

    assert result.exit_code == 0
    assert result.raw_events
    assert result.stdout_truncated is True
    assert result.stderr_truncated is True
    assert result.stage_status in {"completed_no_signal", "completed_with_signal"}
    archived = _dynamic_dict(result)
    assert archived["stdout_truncated"] is True
    assert archived["stderr_truncated"] is True
    assert archived["raw_events"]


def test_dynamic_marks_compile_failure_without_clean_execution():
    result = audit_dynamic(
        ["this is not valid Python !!!"],
        ["python"],
        backend="subprocess",
        allow_unsafe_subprocess=True,
    )

    assert result.executed is True
    assert result.exit_code == 0
    assert result.stage_status == "compile_failed"
    assert result.stderr


def test_unsupported_language_is_not_sent_to_python_runner(tmp_path: Path, monkeypatch):
    root = tmp_path / "javascript-skill"
    root.mkdir()
    (root / "SKILL.md").write_text(
        "---\nname: javascript-skill\ndescription: A safe fixture.\n---\n"
        "```javascript\nconsole.log('fixture')\n```\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(deep_audit_service, "is_docker_available", lambda: False)

    report = deep_audit_directory(root, allow_unsafe_subprocess=True)

    dynamic = report["dynamic"]
    assert dynamic["stage_status"] == "task_not_started"
    assert dynamic["code_provenance"][0]["language"] == "javascript"
    assert dynamic["code_provenance"][0]["selected"] is False
    assert dynamic["code_provenance"][0]["selection_reason"] == "unsupported_language"
    assert dynamic["payload_assembly"]["strategy"] == "no_payload"
    assert dynamic["reason"] == "没有 Python 语言标记且语法嗅探也未识别出 Python 候选"


def test_code_selection_records_all_four_provenance_reasons():
    code, provenance, reason = _select_code(
        ["print('ok')", "not valid !!!", "console.log('ok')", "pass"],
        ["", "unknown", "javascript", "python"],
    )

    assert code == "print('ok')\n\npass"
    assert reason == "concatenate_selected_python_candidates"
    assert [item["selection_reason"] for item in provenance] == [
        "python_syntax_sniffed",
        "unknown_language_not_python",
        "unsupported_language",
        "python_language_match",
    ]


def test_text_truncation_preserves_head_tail_and_marker():
    value = "HEAD-" + ("x" * 100) + "-TAIL"

    bounded, truncated = _bounded_text(value, limit=64)

    assert truncated is True
    assert bounded.startswith("HEAD-")
    assert bounded.endswith("-TAIL")
    assert TRUNCATION_MARKER.split("{omitted}")[0] in bounded
    marker_match = re.search(r"\.\.\.\[middle truncated: (\d+) characters\]\.\.\.", bounded)
    assert marker_match
    marker = marker_match.group(0)
    full_marker = f"\n{marker}\n"
    assert int(marker_match.group(1)) == len(value) - (len(bounded) - len(full_marker))
    assert len(bounded) <= 64


def test_raw_event_archive_has_explicit_total_byte_limit():
    result = audit_dynamic(
        [
            (
                "for _ in range(20000):\n"
                "    compile('1' * 300, '<safe-fixture>', 'exec')"
            )
        ],
        ["python"],
        backend="subprocess",
        allow_unsafe_subprocess=True,
    )

    assert result.raw_events_truncated is True
    assert result.raw_events_bytes <= 1_048_576
    assert result.raw_events_limit == 1_048_576
    assert result.raw_events_total >= 20_000
    assert len(result.raw_events) < 20_000
