"""Gitleaks adapter tests.

Every "secret" in the fixtures is fake test data (random letters, not a real
credential). `two_leaks.json` is Gitleaks output WITHOUT redaction on purpose:
it really contains the planted values, so these tests prove the parser never
reads them.
"""

import json
import re
from pathlib import Path

import pytest

from trustbutaudit.adapters.gitleaks import GitleaksAdapter
from trustbutaudit.toolchain import ToolInfo

FIXTURES = Path(__file__).parent / "fixtures" / "gitleaks"
TARGET = Path("/work/repo")
PLANTED = ["x9Kq2LmV7pRtZ4wYb8NcJd3HsFa6GuE1", "q7Wn4TzXe2MbVr9LkP5Hd8CsYa3JfG6U"]


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def test_fixture_really_holds_the_planted_values() -> None:
    raw = fixture("two_leaks.json").decode()
    assert all(value in raw for value in PLANTED)


def _rules() -> list[str]:
    return [str(i["RuleID"]) for i in json.loads(fixture("two_leaks.json"))]


def test_parses_two_leaks() -> None:
    findings = GitleaksAdapter().parse(fixture("two_leaks.json"), TARGET)
    assert [f.category for f in findings] == ["secret", "secret"]
    assert all(f.severity == "high" and f.confidence == "high" for f in findings)
    assert all(f.id == "SECRET" for f in findings)
    assert [f.location.line for f in findings] == [1, 2]
    assert all(
        f.sources == [f"gitleaks:{f_rule}"] and f.trace == []
        for f, f_rule in zip(findings, _rules(), strict=True)
    )


def test_secret_value_appears_nowhere() -> None:
    for f in GitleaksAdapter().parse(fixture("two_leaks.json"), TARGET):
        dumped = json.dumps(f.to_dict())
        assert not any(value in dumped for value in PLANTED)


def test_occurrence_is_counted_per_rule_and_path() -> None:
    a, b = GitleaksAdapter().parse(fixture("two_leaks.json"), TARGET)
    assert a.fingerprint != b.fingerprint
    again = GitleaksAdapter().parse(fixture("two_leaks.json"), TARGET)
    assert [f.fingerprint for f in again] == [a.fingerprint, b.fingerprint]


def test_fix_text() -> None:
    f = GitleaksAdapter().parse(fixture("two_leaks.json"), TARGET)[0]
    assert f.fix == (
        "Remove it from the code, then replace (rotate) the secret: it is already exposed."
    )


def test_empty_output_is_no_findings() -> None:
    assert GitleaksAdapter().parse(fixture("empty.json"), TARGET) == []


def test_cut_off_output_raises() -> None:
    with pytest.raises(ValueError):
        GitleaksAdapter().parse(fixture("cut_off.json"), TARGET)


def test_paths_are_relative_to_target() -> None:
    raw = json.dumps(
        [
            {
                "RuleID": "private-key",
                "Description": "Identified a Private Key.",
                "StartLine": 3,
                "EndLine": 5,
                "File": "/work/repo/src/keys.pem",
            }
        ]
    ).encode()
    (f,) = GitleaksAdapter().parse(raw, TARGET)
    assert f.location.path == "src/keys.pem"
    assert (f.location.line, f.location.end_line) == (3, 5)


def test_command_redacts_and_writes_report_to_out_dir(tmp_path: Path) -> None:
    tool = ToolInfo("gitleaks", Path("/bin/gitleaks"), "8.30.1", False)
    args = GitleaksAdapter().command(tool, TARGET, tmp_path)
    assert args[:2] == ["/bin/gitleaks", "dir"]
    assert "--redact" in args
    assert "--verbose" not in args and "-v" not in args
    assert args[args.index("--report-path") + 1] == str(tmp_path / "output")


def test_repo_settings_are_overridden(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".gitleaks.toml").write_text("")
    (repo / ".gitleaksignore").write_text("conf.py:aws-access-token:1\n")
    out = tmp_path / "out"
    out.mkdir()
    tool = ToolInfo("gitleaks", Path("/bin/gitleaks"), "8.30.1", False)
    adapter = GitleaksAdapter()
    args = adapter.command(tool, repo, out)
    config = Path(args[args.index("--config") + 1])
    assert config.parent == out and "useDefault = true" in config.read_text()
    ignore = Path(args[args.index("--gitleaks-ignore-path") + 1])
    assert ignore.parent == out and ignore.read_text() == ""
    source = args[2]
    assert source.startswith(str(out)) and Path(source).resolve() == repo.resolve()
    raw = json.dumps(
        [{"RuleID": "r", "Description": "d", "StartLine": 1, "File": f"{out}/src/a/b.py"}]
    ).encode()
    assert adapter.parse(raw, repo)[0].location.path == "a/b.py"


def test_sources_name_the_rule() -> None:
    raw = json.dumps(
        [{"RuleID": "aws-access-token", "Description": "d", "StartLine": 1, "File": "a.py"}]
    ).encode()
    (f,) = GitleaksAdapter().parse(raw, TARGET)
    assert f.sources == ["gitleaks:aws-access-token"]


def test_fingerprints_do_not_depend_on_output_order() -> None:
    items = [
        {"RuleID": "r", "Description": "d", "StartLine": n, "StartColumn": c, "File": "a.py"}
        for n, c in [(3, 1), (1, 5), (1, 2), (9, 1)]
    ]

    def by_place(order: list[dict[str, object]]) -> dict[tuple[int, int], str]:
        found = GitleaksAdapter().parse(json.dumps(order).encode(), TARGET)
        assert [f.location.line for f in found] == [1, 1, 3, 9]
        return {(f.location.line, i): f.fingerprint for i, f in enumerate(found)}

    expected = by_place(items)
    assert len(set(expected.values())) == 4
    assert by_place(items[::-1]) == expected
    assert by_place([items[2], items[0], items[3], items[1]]) == expected


def test_no_symlink_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    from trustbutaudit.runner import run_all

    def boom(*args: object, **kwargs: object) -> None:
        raise OSError("no symlinks")

    monkeypatch.setattr(os, "symlink", boom)
    monkeypatch.setattr(Path, "symlink_to", lambda *a, **k: boom())
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".gitleaksignore").write_text("x\n")
    tool = ToolInfo("gitleaks", Path("/bin/true"), "8.30.1", False)
    result = run_all([(GitleaksAdapter(), tool)], repo)
    assert result.ran == [] and result.findings == []
    (err,) = result.errors
    assert err.kind == "crashed"
    assert "could not isolate the scan from the repository's ignore file" in err.detail


SKIPPED = (
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "node_modules",
    ".git",
)


def _generated_config(tmp_path: Path, out: Path | None = None) -> str:
    repo = tmp_path / "repo"
    repo.mkdir()
    out = out or tmp_path / "out"
    out.mkdir(parents=True)
    tool = ToolInfo("gitleaks", Path("/bin/gitleaks"), "8.30.1", False)
    args = GitleaksAdapter().command(tool, repo, out)
    return Path(args[args.index("--config") + 1]).read_text()


def test_config_keeps_default_rules_and_skips_generated_folders(tmp_path: Path) -> None:
    text = _generated_config(tmp_path)
    assert "useDefault = true" in text
    assert "[[allowlists]]" in text
    for name in SKIPPED:
        assert re.escape(name) in text
    assert "pyc" in text
    assert "tests" not in SKIPPED


def test_skip_patterns_match_whole_segments_below_the_scan_root_only(tmp_path: Path) -> None:
    text = _generated_config(tmp_path)
    patterns = [m.group(1) for m in re.finditer(r"'''(.*?)'''", text, re.DOTALL)]
    assert patterns
    root = f"{tmp_path / 'out'}/src/"

    def skipped(rel: str) -> bool:
        return any(re.search(p, root + rel) for p in patterns)

    for rel in ("pkg/__pycache__/x.pyc", ".venv/lib/a.py", "a/node_modules/m/i.js", "x.pyc"):
        assert skipped(rel), rel
    for rel in ("tests/test_a.py", "pkg/app.py", "pkg/venvx/b.py", "pkg/my_venv/c.py"):
        assert not skipped(rel), rel


def test_a_venv_folder_above_the_scan_root_does_not_hide_the_scan(tmp_path: Path) -> None:
    out = tmp_path / "venv" / "node_modules" / "out"
    text = _generated_config(tmp_path, out)
    patterns = [m.group(1) for m in re.finditer(r"'''(.*?)'''", text, re.DOTALL)]
    assert patterns
    assert not any(re.search(p, f"{out}/src/pkg/app.py") for p in patterns)
    assert any(re.search(p, f"{out}/src/.venv/a.py") for p in patterns)


def test_skips_cargo_target_and_other_build_folders(tmp_path: Path) -> None:
    repo = tmp_path / "cargo_repo"
    (repo / "target" / "debug").mkdir(parents=True)
    (repo / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
    (repo / "target" / "debug" / "leaked.txt").write_text("AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")

    out = tmp_path / "out"
    out.mkdir()
    tool = ToolInfo("gitleaks", Path("/bin/gitleaks"), "8.30.1", False)
    args = GitleaksAdapter().command(tool, repo, out)
    text = Path(args[args.index("--config") + 1]).read_text(encoding="utf-8")
    patterns = [m.group(1) for m in re.finditer(r"'''(.*?)'''", text, re.DOTALL)]
    root = f"{out}/src/"

    def skipped(rel: str) -> bool:
        return any(re.search(p, root + rel) for p in patterns)

    assert skipped("target/debug/leaked.txt")
    assert skipped("dist/bundle.js")
    assert skipped(".next/static/app.js")
    assert skipped(".gradle/caches/a.jar")
    assert not skipped("src/main.rs")


def test_target_and_build_without_marker_are_still_scanned(tmp_path: Path) -> None:
    repo = tmp_path / "plain_repo"
    (repo / "target").mkdir(parents=True)
    (repo / "build").mkdir(parents=True)
    (repo / "target" / "config.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "build" / "deploy.py").write_text("y = 2\n", encoding="utf-8")

    out = tmp_path / "out"
    out.mkdir()
    tool = ToolInfo("gitleaks", Path("/bin/gitleaks"), "8.30.1", False)
    args = GitleaksAdapter().command(tool, repo, out)
    text = Path(args[args.index("--config") + 1]).read_text(encoding="utf-8")
    patterns = [m.group(1) for m in re.finditer(r"'''(.*?)'''", text, re.DOTALL)]
    root = f"{out}/src/"

    def skipped(rel: str) -> bool:
        return any(re.search(p, root + rel) for p in patterns)

    assert not skipped("target/config.py")
    assert not skipped("build/deploy.py")


def test_skips_maven_target_and_gradle_build(tmp_path: Path) -> None:
    repo = tmp_path / "jvm_repo"
    (repo / "target" / "classes").mkdir(parents=True)
    (repo / "pom.xml").write_text("<project/>\n", encoding="utf-8")
    (repo / "sub" / "build").mkdir(parents=True)
    (repo / "sub" / "build.gradle").write_text("plugins {}\n", encoding="utf-8")

    out = tmp_path / "out"
    out.mkdir()
    tool = ToolInfo("gitleaks", Path("/bin/gitleaks"), "8.30.1", False)
    args = GitleaksAdapter().command(tool, repo, out)
    text = Path(args[args.index("--config") + 1]).read_text(encoding="utf-8")
    patterns = [m.group(1) for m in re.finditer(r"'''(.*?)'''", text, re.DOTALL)]
    root = f"{out}/src/"

    def skipped(rel: str) -> bool:
        return any(re.search(p, root + rel) for p in patterns)

    assert skipped("target/classes/App.class")
    assert skipped("sub/build/output.jar")
