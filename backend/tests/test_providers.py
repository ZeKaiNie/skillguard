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
    assert discovered[str(tmp_path / "skills" / "中文技能" / "nested")]["parent_node_id"] is None
    assert discovered[str(tmp_path / "plugins" / "demo" / "skills" / "plugin-skill")][
        "source_type"
    ] == "plugin"
    assert discovered[str(tmp_path / "builtin" / "skills" / "built-in")]["source_type"] == "builtin"
    assert result["install_targets"] == [
        {"scope": "user", "path": str(tmp_path / "install-target"), "default": True}
    ]


def test_discovery_tree_links_only_nested_skills_in_same_root(monkeypatch, tmp_path: Path):
    _configure_provider_roots(monkeypatch, tmp_path)
    root = tmp_path / "skills"
    parent = root / "universal-exam-cram-coach"
    (parent / "SKILL.md").parent.mkdir(parents=True)
    (parent / "SKILL.md").write_text("parent", encoding="utf-8")
    for index in range(9):
        child = parent / "skills" / f"child-{index}"
        child.mkdir(parents=True)
        (child / "SKILL.md").write_text(f"child-{index}", encoding="utf-8")
    sibling = root / "sibling"
    sibling.mkdir()
    (sibling / "SKILL.md").write_text("sibling", encoding="utf-8")
    unrelated_parent = tmp_path / "plugins" / "demo" / "skills" / "container"
    unrelated_parent.mkdir(parents=True)
    (unrelated_parent / "SKILL.md").write_text("plugin parent", encoding="utf-8")
    plugin_child = unrelated_parent / "nested"
    plugin_child.mkdir()
    (plugin_child / "SKILL.md").write_text("plugin child", encoding="utf-8")

    result = providers.discover_providers()[0]
    nodes = {item["path"]: item for item in result["discovery_nodes"]}
    parent_path = str(parent)
    assert len(nodes) == 13
    assert nodes[parent_path]["parent_node_id"] is None
    assert nodes[parent_path]["depth"] == 0
    for index in range(9):
        child = nodes[str(parent / "skills" / f"child-{index}")]
        assert child["parent_node_id"] == nodes[parent_path]["node_id"]
        assert child["depth"] == 1
    assert nodes[str(sibling)]["parent_node_id"] is None
    assert nodes[str(unrelated_parent)]["parent_node_id"] is None
    assert nodes[str(plugin_child)]["parent_node_id"] == nodes[str(unrelated_parent)]["node_id"]
    assert str(tmp_path / "plugins" / "demo" / "skills") not in nodes

    assert {item["path"] for item in result["discovered_skills"]} == set(nodes)


def test_discovery_node_id_is_shared_across_provider_roots(monkeypatch, tmp_path: Path):
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "SKILL.md").write_text("shared", encoding="utf-8")
    monkeypatch.setattr(
        providers,
        "PROVIDERS",
        {
            "one": {"user": [shared], "project": []},
            "two": {"user": [shared], "project": []},
        },
    )
    monkeypatch.setattr(
        providers,
        "DISCOVERY_ROOTS",
        {
            "one": {"user": [providers.DiscoveryRoot(shared)], "project": []},
            "two": {"user": [providers.DiscoveryRoot(shared)], "project": []},
        },
    )

    results = providers.discover_providers()

    assert results[0]["discovery_nodes"][0]["node_id"] == results[1]["discovery_nodes"][0]["node_id"]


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
        directory = skills / f"directory-{index}"
        directory.mkdir()
        (directory / "SKILL.md").write_text("skill", encoding="utf-8")
        for asset_index in range(4):
            (directory / f"asset-{asset_index}").write_text("asset", encoding="utf-8")
    monkeypatch.setattr(providers, "MAX_DISCOVERY_ENTRIES", 3)

    result = providers.discover_providers()[0]

    assert any("已截断" in error for error in result["scan_errors"])
    diagnostic = result["discovery_diagnostics"][0]
    assert diagnostic["truncated"] is True
    assert diagnostic["errors"]
    assert all(item["truncated"] for item in diagnostic["subtrees"])
    assert all(
        "技能目录内容超过 3" in error["reason"]
        for item in diagnostic["subtrees"]
        for error in item["errors"]
    )


def test_large_skill_subtree_does_not_starve_siblings(monkeypatch, tmp_path: Path):
    _configure_provider_roots(monkeypatch, tmp_path)
    root = tmp_path / "skills"
    root.mkdir()
    giant = root / "giant"
    giant.mkdir()
    (giant / "SKILL.md").write_text("giant", encoding="utf-8")
    for index in range(30):
        (giant / f"asset-{index}").write_text("asset", encoding="utf-8")
    sibling = root / "sibling"
    sibling.mkdir()
    (sibling / "SKILL.md").write_text("sibling", encoding="utf-8")
    monkeypatch.setattr(providers, "MAX_DISCOVERY_ENTRIES", 20)

    result = providers.discover_providers()[0]
    paths = {item["path"] for item in result["discovery_nodes"]}

    assert str(giant) in paths
    assert str(sibling) in paths
    subtrees = {
        item["path"]: item
        for item in result["discovery_diagnostics"][0]["subtrees"]
    }
    assert subtrees[str(giant)]["truncated"] is True
    assert subtrees[str(sibling)]["truncated"] is False
    assert any(
        "技能目录内容超过 20" in error["reason"]
        for error in subtrees[str(giant)]["errors"]
    )


def test_global_discovery_limit_preserves_results_and_has_distinct_diagnostic(
    monkeypatch, tmp_path: Path
):
    _configure_provider_roots(monkeypatch, tmp_path)
    root = tmp_path / "skills"
    root.mkdir()
    giant = root / "giant"
    giant.mkdir()
    (giant / "SKILL.md").write_text("giant", encoding="utf-8")
    for index in range(20):
        (giant / f"asset-{index}").write_text("asset", encoding="utf-8")
    sibling = root / "sibling"
    sibling.mkdir()
    (sibling / "SKILL.md").write_text("sibling", encoding="utf-8")
    monkeypatch.setattr(providers, "MAX_DISCOVERY_ENTRIES", 100)
    monkeypatch.setattr(providers, "MAX_DISCOVERY_TOTAL_ENTRIES", 8)

    result = providers.discover_providers()[0]
    paths = {item["path"] for item in result["discovery_nodes"]}
    diagnostic = result["discovery_diagnostics"][0]

    assert str(giant) in paths
    assert str(sibling) not in paths
    assert diagnostic["scanned_entries"] == 8
    assert any("整个发现目录总量超过 8" in error for error in result["scan_errors"])
    giant_subtree = next(
        item for item in diagnostic["subtrees"] if item["path"] == str(giant)
    )
    assert giant_subtree["truncated"] is True
    assert any("整个发现目录总量超过 8" in error["reason"] for error in giant_subtree["errors"])


def test_iterator_error_preserves_discovered_files(monkeypatch, tmp_path: Path):
    _configure_provider_roots(monkeypatch, tmp_path)
    root = tmp_path / "skills"
    root.mkdir()
    broken = root / "broken"
    broken.mkdir()
    skill_file = broken / "SKILL.md"
    skill_file.write_text("broken", encoding="utf-8")
    sibling = root / "sibling"
    sibling.mkdir()
    (sibling / "SKILL.md").write_text("sibling", encoding="utf-8")

    original_scandir = providers.os.scandir

    class IteratorFailure:
        def __init__(self, iterator):
            self.iterator = iterator
            self.failed = False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.iterator.close()
            return False

        def __iter__(self):
            return self

        def __next__(self):
            if self.failed:
                raise StopIteration
            entry = next(self.iterator)
            if Path(entry.path) == skill_file:
                self.failed = True
                return entry
            return entry

    def scandir(path):
        iterator = original_scandir(path)
        if Path(path) == broken:
            class FailingIterator(IteratorFailure):
                def __next__(self):
                    if self.failed:
                        raise OSError("iterator failure")
                    return super().__next__()

            return FailingIterator(iterator)
        return iterator

    monkeypatch.setattr(providers.os, "scandir", scandir)

    result = providers.discover_providers()[0]
    paths = {item["path"] for item in result["discovery_nodes"]}

    assert str(skill_file.parent) in paths
    assert str(sibling) in paths
    assert any("iterator failure" in error for error in result["scan_errors"])
