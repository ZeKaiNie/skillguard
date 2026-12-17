import base64
import hashlib
import json

import pytest

from skillguard.audit.parser import parse_skill
from skillguard.storage import ContentMismatchError, NotFoundError, SQLiteStore, StorageError


def files():
    return [
        {"path": "SKILL.md", "text_content": "---\nname: hello\ndescription: A helper\n---\nSay hello.\n"},
        {"path": "assets/icon.bin", "binary": True, "bytes": b"\x00\xfficon", "media_type": "application/octet-stream"},
    ]


def create(store, *, skill_id="skill-1"):
    return store.create_skill(
        {"id": skill_id, "name": "Hello helper", "description": "A greeting skill", "source": "pasted"},
        files(),
    )


def report(skill, *, audit_id="audit-1", status="complete"):
    return {
        "schema_version": "1",
        "audit_id": audit_id,
        "skill_id": skill["id"],
        "content_sha256": skill["content_sha256"],
        "status": status,
        "risk_score": 25,
        "risk_level": "high",
        "verdict": "high_risk",
        "score_version": "skillguard-score-v1",
        "findings": [
            {
                "id": "SG-001:abc",
                "rule_id": "SG-001",
                "source": "static",
                "severity": "high",
                "category": "shell_command",
                "title": "Unsafe command",
                "why_it_matters": "It may damage data.",
                "remediation": "Remove it.",
                "confidence": 0.9,
                "fingerprint": "abc",
                "evidence": {"path": "SKILL.md", "line_start": 4, "line_end": 4, "snippet": "Say hello."},
            }
        ],
    }


def test_skill_snapshot_is_persisted_across_reopen_with_binary_bytes_and_metadata(tmp_path):
    db_path = tmp_path / "nested" / "skillguard.sqlite3"
    store = SQLiteStore(db_path)
    saved = create(store)
    expected = saved["content_sha256"]
    assert saved["file_count"] == 2
    assert len(expected) == 64
    assert saved["files"][0]["path"] == "SKILL.md"
    binary = next(item for item in saved["files"] if item["binary"])
    assert base64.b64decode(binary["binary_content_base64"]) == b"\x00\xfficon"

    reopened = SQLiteStore(db_path)
    loaded = reopened.require_skill("skill-1", include_files=True)
    assert loaded["content_sha256"] == expected
    assert loaded["metadata"] == {}
    assert next(item for item in loaded["files"] if item["path"] == "SKILL.md")["text_content"].endswith("Say hello.\n")


def test_snapshot_hash_is_order_independent_and_actual_bytes_are_checked():
    store = SQLiteStore(":memory:")
    first = store.create_skill({"id": "a", "name": "A"}, files())
    reversed_files = list(reversed(files()))
    assert SQLiteStore.compute_content_hash(first["files"]) == first["content_sha256"]
    # Enumeration order does not affect the identity of a snapshot.
    other = store.create_skill({"id": "b", "name": "B"}, reversed_files)
    assert other["content_sha256"] == first["content_sha256"]
    digest = hashlib.sha256()
    for path, payload in (("SKILL.md", b"---\nname: hello\ndescription: A helper\n---\nSay hello.\n"), ("assets/icon.bin", b"\x00\xfficon")):
        digest.update(path.encode("utf-8"))
        digest.update(b"\0")
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)
    assert first["content_sha256"] == digest.hexdigest()
    parsed = parse_skill(
        {
            "SKILL.md": b"---\nname: hello\ndescription: A helper\n---\nSay hello.\n",
            "assets/icon.bin": b"\x00\xfficon",
        }
    )
    assert parsed.content_sha256 == first["content_sha256"]
    with pytest.raises(StorageError, match="file hash mismatch"):
        store.create_skill(
            {"id": "bad", "name": "Bad"},
            [{"path": "SKILL.md", "text_content": "changed", "sha256": "0" * 64}],
        )


def test_path_traversal_and_missing_skill_markdown_are_rejected():
    store = SQLiteStore(":memory:")
    with pytest.raises(StorageError, match="invalid snapshot path"):
        store.create_skill({"id": "bad"}, [{"path": "../outside", "text_content": "x"}, {"path": "SKILL.md", "text_content": "y"}])
    with pytest.raises(StorageError, match="SKILL.md is required"):
        store.create_skill({"id": "bad"}, [{"path": "readme.txt", "text_content": "x"}])
    assert store.get_skill("bad") is None


def test_file_directory_prefix_conflicts_are_rejected():
    store = SQLiteStore(":memory:")
    with pytest.raises(StorageError, match="both a file and a directory"):
        store.create_skill(
            {"id": "prefix-conflict"},
            [
                {"path": "SKILL.md", "text_content": "name: example"},
                {"path": "assets", "text_content": "this is a file"},
                {"path": "assets-extra.txt", "text_content": "separate file"},
                {"path": "assets/icon.bin", "binary": True, "bytes": b"icon"},
            ],
        )
    assert store.get_skill("prefix-conflict") is None


def test_utf8_bytes_are_text_unless_explicitly_marked_binary():
    store = SQLiteStore(":memory:")
    saved = store.create_skill(
        {"id": "utf8-bytes"},
        [
            {"path": "SKILL.md", "content": b"---\nname: bytes\n---\nhello\n"},
            {"path": "notes.txt", "content": "café".encode("utf-8")},
            {"path": "assets/icon.bin", "content": b"icon", "binary": True},
            {"path": "assets/raw.bin", "content": b"\xff\x00"},
        ],
    )
    by_path = {item["path"]: item for item in saved["files"]}
    skill_md = by_path["SKILL.md"]
    notes = by_path["notes.txt"]
    icon = by_path["assets/icon.bin"]
    raw = by_path["assets/raw.bin"]
    assert skill_md["binary"] is False
    assert skill_md["text_content"].startswith("---\nname: bytes")
    assert notes["binary"] is False
    assert notes["text_content"] == "café"
    assert icon["binary"] is True
    assert base64.b64decode(icon["binary_content_base64"]) == b"icon"
    assert raw["binary"] is True
    assert base64.b64decode(raw["binary_content_base64"]) == b"\xff\x00"


def test_duplicate_snapshot_paths_roll_back_skill_and_files():
    store = SQLiteStore(":memory:")
    with pytest.raises(StorageError, match="duplicate normalized"):
        store.create_skill(
            {"id": "duplicate"},
            [{"path": "SKILL.md", "text_content": "one"}, {"path": "SKILL.md", "text_content": "two"}],
        )
    assert store.get_skill("duplicate") is None


def test_enabled_state_filter_and_delete_are_transactional():
    store = SQLiteStore(":memory:")
    create(store)
    disabled = store.update_enabled("skill-1", False)
    assert disabled["enabled"] is False
    assert store.list_skills(enabled=False)[1] == 1
    assert store.list_skills(enabled=True)[1] == 0
    with pytest.raises(NotFoundError):
        store.update_enabled("missing", True)
    store.delete_skill("skill-1")
    assert store.get_skill("skill-1") is None
    with pytest.raises(NotFoundError):
        store.delete_skill("skill-1")


def test_report_findings_and_ordered_events_survive_restart(tmp_path):
    db_path = tmp_path / "audits.sqlite3"
    store = SQLiteStore(db_path)
    skill = create(store)
    saved = store.save_report(report(skill, status="running"))
    assert saved["findings"][0]["evidence"]["line_start"] == 4
    first = store.append_event("audit-1", "stage_started", {"stage": "parse"}, event_id="event-1")
    second = store.append_event("audit-1", "finding", {"finding_id": "SG-001:abc"}, event_id="event-2")
    assert (first["sequence"], second["sequence"]) == (1, 2)

    reopened = SQLiteStore(db_path)
    assert reopened.get_report("audit-1") == saved
    replay = reopened.list_events("audit-1")
    assert [item["event_type"] for item in replay] == ["stage_started", "finding"]
    assert reopened.list_events("audit-1", after_sequence=1)[0]["event_id"] == "event-2"
    assert reopened.require_skill("skill-1")["risk_score"] == 25


def test_pending_reports_and_events_are_discoverable_after_restart(tmp_path):
    db_path = tmp_path / "pending.sqlite3"
    store = SQLiteStore(db_path)
    skill = create(store)
    queued = store.save_report(report(skill, audit_id="audit-queued", status="queued"))
    running = store.save_report(report(skill, audit_id="audit-running", status="running"))
    store.append_event("audit-running", "stage_started", {"stage": "parse"}, event_id="event-restart")

    reopened = SQLiteStore(db_path)
    pending = {item["audit_id"]: item for item in reopened.list_pending_reports()}
    assert set(pending) == {"audit-queued", "audit-running"}
    assert pending["audit-queued"] == queued
    assert reopened.list_events("audit-running")[0]["event_id"] == "event-restart"

    completed = dict(running)
    completed.update(status="partial", finished_at="2026-12-17T17:00:00Z")
    reopened.save_report(completed)
    assert {item["audit_id"] for item in reopened.list_pending_reports()} == {"audit-queued"}


def test_stale_report_is_rejected_and_failed_upsert_leaves_previous_snapshot_intact():
    store = SQLiteStore(":memory:")
    original = create(store)
    wrong_report = report(original)
    wrong_report["content_sha256"] = "0" * 64
    with pytest.raises(ContentMismatchError):
        store.save_report(wrong_report)
    assert store.get_report("audit-1") is None

    with pytest.raises(StorageError, match="skill content hash"):
        store.create_skill({"id": "skill-1", "name": "Changed", "content_sha256": "f" * 64}, [{"path": "SKILL.md", "text_content": "changed"}])
    preserved = store.require_skill("skill-1", include_files=True)
    assert preserved["name"] == "Hello helper"
    assert preserved["content_sha256"] == original["content_sha256"]


def test_historical_snapshots_remain_loadable_and_can_finish_audit_after_reimport():
    store = SQLiteStore(":memory:")
    original = create(store)
    changed_files = [{"path": "SKILL.md", "text_content": "---\nname: revised\n---\nNew content.\n"}]
    current = store.create_skill({"id": "skill-1", "name": "Revised"}, changed_files)
    assert current["content_sha256"] != original["content_sha256"]
    assert store.get_skill_snapshot("skill-1", original["content_sha256"])[0]["text_content"].endswith("Say hello.\n")
    assert store.get_skill_snapshot("skill-1", current["content_sha256"])[0]["text_content"].endswith("New content.\n")
    finished = store.save_report(report(original, audit_id="audit-old"))
    assert finished["content_sha256"] == original["content_sha256"]
    assert store.require_skill("skill-1")["risk_score"] == 0  # an old run cannot overwrite current posture


def test_report_and_findings_are_saved_atomically_on_constraint_failure():
    store = SQLiteStore(":memory:")
    skill = create(store)
    invalid = report(skill)
    invalid["findings"].append(dict(invalid["findings"][0]))  # duplicate finding id violates the normalized table
    with pytest.raises(Exception):
        store.save_report(invalid)
    assert store.get_report("audit-1") is None


def test_list_skills_search_risk_sort_and_paging():
    store = SQLiteStore(":memory:")
    one = create(store, skill_id="a")
    store.save_report(report(one))
    store.create_skill({"id": "b", "name": "Notes", "description": "plain notes", "source": "example"}, [{"path": "SKILL.md", "text_content": "---\nname: Notes\n---\n"}])
    items, total = store.list_skills(query="notes", risk="unknown", enabled=True, sort="name", descending=False)
    assert total == 1 and [item["id"] for item in items] == ["b"]
    first_page, total = store.list_skills(limit=1, sort="name", descending=False)
    assert total == 2 and len(first_page) == 1 and first_page[0]["id"] == "a"
    assert store.overview()["skill_count"] == 2


def test_file_backed_event_appends_serialize_under_concurrency(tmp_path):
    """WAL plus the write transaction must preserve every event under overlap."""
    from concurrent.futures import ThreadPoolExecutor

    db_path = tmp_path / "concurrent.sqlite3"
    store = SQLiteStore(db_path)
    skill = create(store)
    store.save_report(report(skill, status="running"))

    def append(index: int) -> str:
        worker_store = SQLiteStore(db_path)
        return worker_store.append_event("audit-1", "finding", {"index": index})["event_id"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        event_ids = list(pool.map(append, range(32)))

    assert len(event_ids) == 32
    events = store.list_events("audit-1")
    assert len(events) == 32
    assert [event["sequence"] for event in events] == list(range(1, 33))
    assert {event["data"]["index"] for event in events} == set(range(32))
