import importlib.util
import json
from datetime import date
from pathlib import Path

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
