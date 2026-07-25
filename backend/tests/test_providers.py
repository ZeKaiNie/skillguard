from pathlib import Path

from app.services import providers


def _configure_provider_roots(monkeypatch, root: Path) -> None:
    monkeypatch.setattr(
        providers,
        "PROVIDERS",
        {
            "antigravity": {
                "user": [root / "install-target"],
                "project": [],
            }
        },
    )
    monkeypatch.setattr(
        providers,
        "DISCOVERY_ROOTS",
        {
            "antigravity": {
                "user": [
                    providers.DiscoveryRoot(root / "skills"),
                    providers.DiscoveryRoot(root / "plugins/*/skills", source_type="plugin", glob=True),
                    providers.DiscoveryRoot(root / "builtin/skills", source_type="builtin"),
                ],
                "project": [],
            }
        },
    )


def test_discover_nested_chinese_plugin_and_builtin_skills(monkeypatch, tmp_path: Path):
    _configure_provider_roots(monkeypatch, tmp_path)
    (tmp_path / "skills" / "中文技能" / "nested").mkdir(parents=True)
    (tmp_path / "skills" / "中文技能" / "nested" / "SKILL.md").write_text("skill", encoding="utf-8")
    (tmp_path / "plugins" / "demo" / "skills" / "plugin-skill").mkdir(parents=True)
    (tmp_path / "plugins" / "demo" / "skills" / "plugin-skill" / "SKILL.md").write_text(
        "plugin", encoding="utf-8"
    )
    (tmp_path / "builtin" / "skills" / "built-in").mkdir(parents=True)
    (tmp_path / "builtin" / "skills" / "built-in" / "SKILL.md").write_text(
        "builtin", encoding="utf-8"
    )

    result = providers.discover_providers()[0]

    discovered = {item["path"]: item for item in result["discovered_skills"]}
    assert discovered[str(tmp_path / "skills" / "中文技能" / "nested")]["source_type"] == "external"
    assert discovered[str(tmp_path / "plugins" / "demo" / "skills" / "plugin-skill")][
        "source_type"
    ] == "plugin"
    assert discovered[str(tmp_path / "builtin" / "skills" / "built-in")]["source_type"] == "builtin"
    assert result["install_targets"] == [
        {"scope": "user", "path": str(tmp_path / "install-target"), "default": True}
    ]


def test_discovery_errors_are_reported_without_failing(monkeypatch, tmp_path: Path):
    _configure_provider_roots(monkeypatch, tmp_path)
    (tmp_path / "skills").mkdir()

    def fail_scan(path):
        raise PermissionError("access denied")

    monkeypatch.setattr(providers, "_iter_skill_files", fail_scan)

    result = providers.discover_providers()[0]

    assert result["discovered_skills"] == []
    assert any("access denied" in error for error in result["scan_errors"])


def test_large_discovery_is_bounded(monkeypatch, tmp_path: Path):
    _configure_provider_roots(monkeypatch, tmp_path)
    skills = tmp_path / "skills"
    skills.mkdir()
    for index in range(5):
        (skills / f"directory-{index}").mkdir()
    monkeypatch.setattr(providers, "MAX_DISCOVERY_ENTRIES", 3)

    result = providers.discover_providers()[0]

    assert any("已截断" in error for error in result["scan_errors"])
