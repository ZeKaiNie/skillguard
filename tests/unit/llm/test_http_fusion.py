"""Integration coverage for merging source-matched LLM findings into reports."""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import httpx

from skillguard.http_api import create_api
from skillguard.llm import ReviewResult
from skillguard.storage import SQLiteStore


def test_http_worker_merges_llm_findings_and_recomputes_score(
    tmp_path: Path, monkeypatch: Any
) -> None:
    source = "---\nname: llm-fusion\n---\nprint(\"safe\")\n"
    addition = {
        "id": "llm:integration",
        "rule_id": "SG-LLM-REVIEW",
        "source": "llm",
        "severity": "high",
        "category": "remote_execution",
        "title": "Model matched a remote execution pattern",
        "why_it_matters": "Remote execution can import unreviewed code.",
        "remediation": "Pin and review the source before executing it.",
        "evidence": {
            "path": "SKILL.md",
            "line_start": 4,
            "line_end": 4,
            "snippet": "print(\"safe\")",
        },
        "confidence": 0.91,
        "fingerprint": "llm-fingerprint-integration",
    }
    fake_result = ReviewResult(
        requested=True,
        status="complete",
        model="test-model",
        summary="Matched one source-backed concern.",
        findings=(addition,),
        new_findings=(addition,),
        note=None,
    )
    monkeypatch.setattr(
        "skillguard.http_api.review_skill",
        lambda *args, **kwargs: fake_result,
    )
    monkeypatch.setenv("SKILLGUARD_API_KEY", "test-only-key")

    async def run() -> dict[str, Any]:
        store = SQLiteStore(tmp_path / "llm-fusion.sqlite3")
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=create_api(store=store)),
            base_url="http://test.local",
        ) as client:
            imported = await client.post(
                "/api/v1/skills/import",
                json={"kind": "paste", "skill_md": source},
            )
            assert imported.status_code == 201, imported.text
            audit = await client.post(
                "/api/v1/audits",
                json={"skill_id": imported.json()["id"], "llm_enabled": True},
            )
            assert audit.status_code == 202, audit.text
            audit_id = audit.json()["audit_id"]
            for _ in range(200):
                await asyncio.sleep(0.01)
                report = (await client.get(f"/api/v1/audits/{audit_id}")).json()
                if report["status"] not in {"queued", "running"}:
                    return report
        raise AssertionError("audit did not complete")

    report = asyncio.run(run())
    matched = [item for item in report["findings"] if item["source"] == "llm"]
    assert report["status"] == "complete", report
    assert report["llm"]["status"] == "complete"
    assert matched and matched[0]["evidence"]["path"] == "SKILL.md"
    assert report["risk_score"] == 25
    assert report["risk_level"] == "moderate"
    assert report["verdict"] == "review_recommended"
