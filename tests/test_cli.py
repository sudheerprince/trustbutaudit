import json
import os
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from scan_helpers import (
    PY,
    FakeAdapter,
    all_fakes,
    fake_lock,
    finding,
    missing,
    opts,
    report,
    scanner_missing,
)

from trustbutaudit import cli, scan, toolchain
from trustbutaudit.adapters.bandit import BanditAdapter
from trustbutaudit.adapters.gitleaks import GitleaksAdapter
from trustbutaudit.adapters.trivy import TrivyAdapter
from trustbutaudit.baseline import BASELINE_PATH, Baseline, BaselineEntry, save_baseline
from trustbutaudit.cli import main
from trustbutaudit.config import Config, ConfigError
from trustbutaudit.reporters.json_report import render_json
from trustbutaudit.reporters.terminal import render_terminal
from trustbutaudit.runner import ScannerError
from trustbutaudit.scan import exit_code, run_scan
from trustbutaudit.toolchain import ToolInfo

REAL_TRIVY_CACHE = scan.trivy_cache_dir
new_high_medium_conf = finding("PD001", "high", "medium")
new_high_low_conf = finding("PD001", "high", "low")


def no_fetch(url: str) -> bytes:
    raise AssertionError(f"a test tried to download {url}")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No test downloads anything or touches the real caches."""
    monkeypatch.setattr(cli, "cache_dir", lambda: tmp_path / "tool-cache")
    monkeypatch.setattr(cli, "default_fetch", no_fetch)
    monkeypatch.setattr(scan, "cache_dir", lambda: tmp_path / "tool-cache")
    monkeypatch.setattr(scan, "trivy_cache_dir", lambda: tmp_path / "trivy-cache")
    monkeypatch.delenv("CI", raising=False)


@pytest.fixture
def fakes(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[Any]]:
    """Make `main` scan with fake adapters. Put findings in the returned dict."""
    store: dict[str, list[Any]] = {"gitleaks": [], "trivy": [], "bandit": [], "privacy": []}
    errors: dict[str, list[str]] = {"missing": []}

    def adapters(cfg: Config, o: scan.ScanOptions, root: Path) -> list[Any]:
        return [FakeAdapter(n, store[n]) for n in ("gitleaks", "trivy", "bandit", "privacy")]

    def tools(names: list[str], o: scan.ScanOptions) -> tuple[dict[str, ToolInfo], list[Any]]:
        found = {n: PY for n in names if n not in errors["missing"]}
        errs = [missing(n) for n in names if n in errors["missing"]]
        return found, errs

    monkeypatch.setattr(scan, "default_adapters", adapters)
    monkeypatch.setattr(scan, "resolve_tools", tools)
    store["_missing"] = errors["missing"]
    return store


def repo_with_config(tmp_path: Path, text: str) -> Path:
    repo = tmp_path / "repo"
    (repo / ".trustbutaudit").mkdir(parents=True)
    (repo / ".trustbutaudit" / "config.yml").write_text(text, encoding="utf-8")
    return repo


# --- exit codes -----------------------------------------------------------


def test_exit_0_when_nothing_new() -> None:
    assert exit_code(report(findings=[]), "high", set()) == 0


def test_exit_1_on_new_high() -> None:
    assert exit_code(report(findings=[new_high_medium_conf]), "high", set()) == 1


def test_low_confidence_never_fails() -> None:
    assert exit_code(report(findings=[new_high_low_conf]), "high", set()) == 0


def test_new_check_never_fails() -> None:
    r = report(findings=[finding("PD001", "critical", "high", status="new_check")])
    assert exit_code(r, "low", set()) == 0
    r = report(findings=[finding("PD001", "critical", "high", status="accepted")])
    assert exit_code(r, "low", set()) == 0


def test_expired_fails() -> None:
    r = report(findings=[finding("PD001", "high", "high", status="expired")])
    assert exit_code(r, "high", set()) == 1


def test_below_fail_on_passes_and_none_never_fails() -> None:
    r = report(findings=[finding("PD001", "medium", "high")])
    assert exit_code(r, "high", set()) == 0
    assert exit_code(r, "medium", set()) == 1
    assert exit_code(report(findings=[finding("X", "critical", "high")]), "none", set()) == 0


def test_exit_3_wins() -> None:
    r = report(findings=[new_high_medium_conf], errors=[missing("trivy")])
    assert exit_code(r, "high", {"trivy"}) == 3


def test_error_in_unrequired_scanner_is_not_3() -> None:
    r = report(findings=[], errors=[missing("trivy")])
    assert exit_code(r, "high", {"gitleaks", "bandit", "privacy"}) == 0
    r = report(findings=[new_high_medium_conf], errors=[missing("trivy")])
    assert exit_code(r, "high", {"gitleaks"}) == 1


def test_not_blocking_dependency_does_not_fail() -> None:
    dep = finding("CVE-1", "critical", "high", category="dependency", fp="v1:dep")
    assert exit_code(report(findings=[dep], not_blocking=["v1:dep"]), "high", set()) == 0


# --- run_scan with fakes ----------------------------------------------------


def test_only_option_narrows_required_scanners(tmp_path: Path) -> None:
    adapters = all_fakes()
    r = run_scan(tmp_path, Config(), opts(tmp_path, adapters, only={"secrets"}))
    assert r.required == {"gitleaks"}
    ran = [a.name for a in adapters if a.targets]
    assert ran == ["gitleaks"]
    assert any("left out" in c and "Packages" in c for c in r.coverage)
    r = run_scan(tmp_path, Config(), opts(tmp_path, all_fakes(), only={"deps", "ai"}))
    assert r.required == {"trivy", "privacy"}
    cfg = Config(required_scanners=["gitleaks", "privacy"])
    assert run_scan(tmp_path, cfg, opts(tmp_path, all_fakes(), only={"deps", "ai"})).required == {
        "privacy"
    }


def test_missing_tool_is_not_checked_and_exit_3(tmp_path: Path) -> None:
    adapters = all_fakes()
    tools = {a.name: PY for a in adapters if a.name != "trivy"}
    r = run_scan(tmp_path, Config(), opts(tmp_path, adapters, tools=tools))
    assert [e.scanner for e in r.errors] == ["trivy"]
    assert exit_code(r, "high", r.required) == 3
    assert any("Packages" in c and "not checked" in c for c in r.coverage)
    cfg = Config(required_scanners=["gitleaks", "bandit", "privacy"])
    r = run_scan(tmp_path, cfg, opts(tmp_path, all_fakes(), tools=tools))
    assert exit_code(r, "high", r.required) == 0


def test_repo_without_python_finishes(tmp_path: Path) -> None:  # Review Focus 1
    (tmp_path / "app.js").write_text("console.log(1)\n")
    r = run_scan(tmp_path, Config(), opts(tmp_path, only={"privacy"}))
    assert r.errors == [] and any("Python" in c for c in r.coverage)
    assert exit_code(r, "high", r.required) == 0


def test_real_python_checks_on_a_tiny_repo(tmp_path: Path) -> None:
    (tmp_path / "models.py").write_text(
        "from django.db import models\n\n"
        "class Customer(models.Model):\n"
        "    phone = models.CharField(max_length=20)\n"
    )
    (tmp_path / "views.py").write_text(
        "import logging\nlogger = logging.getLogger(__name__)\n\n"
        "def show(c):\n    logger.info(c.phone)\n"
    )
    (tmp_path / "broken.py").write_text("def (:\n")
    r = run_scan(tmp_path, Config(), opts(tmp_path, only={"privacy", "code"}))
    assert r.errors == []
    assert [f.id for f in r.findings if f.id == "PD001"] == ["PD001"]
    assert r.not_parsed == [("broken.py", "syntax error")]
    assert any("1 Python file could not be parsed and was not checked" in c for c in r.coverage)
    assert set(r.tool_versions) == {"bandit", "privacy"}


def test_too_deeply_nested_file_is_listed_and_not_counted(tmp_path: Path) -> None:
    (tmp_path / "models.py").write_text(
        "from django.db import models\n\n"
        "class Customer(models.Model):\n"
        "    phone = models.CharField(max_length=20)\n"
    )
    (tmp_path / "deep.py").write_text("x = 1" + "+1" * 200000 + "\n")
    r = run_scan(tmp_path, Config(), opts(tmp_path, only={"privacy"}))
    assert r.errors == []
    assert ("deep.py", "too deeply nested to check") in r.not_parsed
    assert any("looked at 1 Python file." in c for c in r.coverage)
    assert not any("looked at 2" in c for c in r.coverage)
    out = render_terminal(r, False)
    assert (
        "deep.py" in out
        and "too deeply nested to check" in json.loads(render_json(r))["not_parsed"][0]["reason"]
    )


def test_repo_scanner_settings_are_mentioned(tmp_path: Path) -> None:
    for name in (".gitleaks.toml", ".bandit", "trivy.yaml", ".trivyignore.yaml"):
        (tmp_path / name).write_text("")
    r = run_scan(tmp_path, Config(), opts(tmp_path, all_fakes()))
    assert r.repo_scanner_settings == [
        ".gitleaks.toml",
        ".bandit",
        "trivy.yaml",
        ".trivyignore.yaml",
    ]


def test_failed_scanner_entries_are_not_fixed(tmp_path: Path) -> None:
    entries = [
        BaselineEntry("v1:s", "SECRET", "a.py", "existing"),
        BaselineEntry("v1:c", "CVE-1", "requirements.txt", "existing"),
        BaselineEntry("v1:b", "BANDIT-B101", "b.py", "existing"),
        BaselineEntry("v1:p", "PD001", "c.py", "existing"),
    ]
    save_baseline(Baseline(1, {"PD001": 1}, entries), tmp_path / BASELINE_PATH)
    adapters = all_fakes()
    adapters[0].mode = "crash"  # gitleaks fails
    r = run_scan(tmp_path, Config(), opts(tmp_path, adapters, only={"secrets", "deps", "code"}))
    fixed = {e.id for e in r.fixed}
    # gitleaks failed and privacy did not run: their entries are kept.
    assert fixed == {"CVE-1", "BANDIT-B101"}
    assert [e.scanner for e in r.errors] == ["gitleaks"]


def test_bad_baseline_is_a_config_error(tmp_path: Path) -> None:
    (tmp_path / BASELINE_PATH).parent.mkdir()
    (tmp_path / BASELINE_PATH).write_text("{not json")
    with pytest.raises(ConfigError, match="baseline"):
        run_scan(tmp_path, Config(), opts(tmp_path, all_fakes()))
    assert main(["scan", str(tmp_path)]) == 2


def git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def git_repo(tmp_path: Path) -> Path:
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "requirements.txt").write_text("examplelib==2.1.0\n")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "first")
    return repo


def test_pr_that_creates_the_baseline_shows_newly_accepted(git_repo: Path) -> None:
    pd = finding("PD001", fp="v1:p1")
    save_baseline(
        Baseline(1, {"PD001": 1}, [BaselineEntry("v1:p1", "PD001", "app.py", "we checked")]),
        git_repo / BASELINE_PATH,
    )
    adapters = all_fakes(privacy=[pd])
    r = run_scan(git_repo, Config(), opts(git_repo, adapters, base="main"))
    assert [e.reason for e in r.newly_accepted] == ["we checked"]
    assert r.findings[0].status == "accepted"
    # Without --base nothing is reported as newly accepted.
    r = run_scan(git_repo, Config(), opts(git_repo, all_fakes(privacy=[pd])))
    assert r.newly_accepted == []


def test_baseline_at_base_is_compared(git_repo: Path) -> None:
    first = BaselineEntry("v1:p1", "PD001", "app.py", "old")
    save_baseline(Baseline(1, {}, [first]), git_repo / BASELINE_PATH)
    git(git_repo, "add", ".")
    git(git_repo, "commit", "-q", "-m", "baseline")
    second = BaselineEntry("v1:p2", "PD001", "b.py", "new one")
    save_baseline(Baseline(1, {}, [first, second]), git_repo / BASELINE_PATH)
    r = run_scan(git_repo, Config(), opts(git_repo, all_fakes(), base="main"))
    assert [e.fingerprint for e in r.newly_accepted] == ["v1:p2"]


def test_missing_base_ref_is_strict_and_said(git_repo: Path) -> None:
    save_baseline(
        Baseline(1, {}, [BaselineEntry("v1:p1", "PD001", "app.py", "x")]),
        git_repo / BASELINE_PATH,
    )
    r = run_scan(git_repo, Config(), opts(git_repo, all_fakes(), base="no-such-ref"))
    assert len(r.newly_accepted) == 1
    assert any("no-such-ref" in c and "not found" in c for c in r.coverage)


def test_base_outside_a_git_repo_says_so(tmp_path: Path) -> None:
    repo = tmp_path / "plain"
    repo.mkdir()
    r = run_scan(repo, Config(), opts(tmp_path, all_fakes(), base="main"))
    notes = [c for c in r.coverage if "main" in c]
    assert len(notes) == 1
    assert "not a git repository" in notes[0] and "shallow" not in notes[0]


def test_advisory_on_untouched_lockfile_does_not_block(git_repo: Path) -> None:
    dep = finding("CVE-1", "high", "high", "requirements.txt", 1, category="dependency")
    r = run_scan(git_repo, Config(), opts(git_repo, all_fakes(trivy=[dep]), base="main"))
    assert r.not_blocking == [dep.fingerprint]
    assert exit_code(r, "high", r.required) == 0
    (git_repo / "requirements.txt").write_text("examplelib==2.1.1\n")
    r = run_scan(git_repo, Config(), opts(git_repo, all_fakes(trivy=[dep]), base="main"))
    assert r.not_blocking == []
    assert exit_code(r, "high", r.required) == 1
    # A scheduled scan (no --base) is strict.
    r = run_scan(git_repo, Config(), opts(git_repo, all_fakes(trivy=[dep])))
    assert r.not_blocking == []


# --- tools: verification, system tools, offline ----------------------------


def install_fakes(cache: Path, tools: tuple[str, ...] = ("gitleaks", "trivy")) -> dict[str, Any]:
    lock, blobs = fake_lock()
    for tool in tools:
        toolchain.install(tool, lock, cache, lambda url: blobs[url])
    return lock


def test_only_verified_cached_tools_are_used(tmp_path: Path) -> None:
    cache = tmp_path / "c"
    lock = install_fakes(cache)
    o = opts(tmp_path, cache=cache, lock=lock)
    found, errors = scan.resolve_tools(["gitleaks", "trivy", "bandit", "privacy"], o)
    assert errors == []
    assert found["gitleaks"].version == "8.30.1" and not found["gitleaks"].from_system
    assert found["bandit"].path == Path(sys.executable)
    assert found["privacy"].path == Path(sys.executable)
    # Tamper with the cached binary: it is no longer used.
    binary = found["trivy"].path
    binary.write_bytes(b"#!/bin/sh\necho evil\n")
    found, errors = scan.resolve_tools(["gitleaks", "trivy"], o)
    assert "trivy" not in found
    assert errors[0].scanner == "trivy" and "SHA-256" in errors[0].detail


def test_marker_must_match_the_lock(tmp_path: Path) -> None:
    cache = tmp_path / "c"
    lock = install_fakes(cache, ("gitleaks",))
    other = json.loads(json.dumps(lock))
    other["gitleaks"]["platforms"][toolchain.platform_key()]["sha256"] = "0" * 64
    found, errors = scan.resolve_tools(["gitleaks"], opts(tmp_path, cache=cache, lock=other))
    assert found == {} and errors[0].scanner == "gitleaks"


def test_uninstalled_tool_tells_how_to_install(tmp_path: Path) -> None:
    lock, _ = fake_lock()
    found, errors = scan.resolve_tools(["gitleaks"], opts(tmp_path, lock=lock))
    assert found == {} and "tools install" in errors[0].detail


def test_system_tool_version_is_shown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    script = bindir / "gitleaks"
    script.write_text("#!/bin/sh\necho 8.99.0\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    lock, _ = fake_lock()
    adapters = [FakeAdapter("gitleaks")]
    o = opts(tmp_path, adapters, lock=lock, system_tools=True, only={"secrets"})
    o.tools = None
    r = run_scan(tmp_path, Config(), o)
    assert r.errors == []
    assert "8.99.0" in r.tool_versions["gitleaks"] and "PATH" in r.tool_versions["gitleaks"]
    assert any("8.99.0" in c for c in r.coverage)
    # Without --system-tools the PATH copy is ignored.
    o = opts(tmp_path, [FakeAdapter("gitleaks")], lock=lock, only={"secrets"})
    o.tools = None
    assert [e.scanner for e in run_scan(tmp_path, Config(), o).errors] == ["gitleaks"]


def test_offline_without_trivy_db_is_not_checked(tmp_path: Path) -> None:
    adapters = all_fakes()
    r = run_scan(tmp_path, Config(), opts(tmp_path, adapters, offline=True))
    assert [e.scanner for e in r.errors] == ["trivy"]
    assert "database" in r.errors[0].detail
    assert not adapters[1].targets  # Trivy was not started
    assert any("Packages" in c and "not checked" in c for c in r.coverage)
    assert exit_code(r, "high", r.required) == 3
    cfg = Config(required_scanners=["gitleaks", "bandit", "privacy"])
    r = run_scan(tmp_path, cfg, opts(tmp_path, all_fakes(), offline=True))
    assert exit_code(r, "high", r.required) == 0


def write_trivy_db(trivy_cache: Path, updated: str) -> None:
    (trivy_cache / "db").mkdir(parents=True)
    (trivy_cache / "db" / "metadata.json").write_text(
        json.dumps(
            {
                "Version": 2,
                "NextUpdate": "2026-12-11T00:00:00Z",
                "UpdatedAt": updated,
                "DownloadedAt": "2026-12-14T09:00:00.5Z",
            }
        )
    )


def test_offline_with_old_trivy_db_shows_its_age(tmp_path: Path) -> None:
    write_trivy_db(tmp_path / "trivy-cache", "2026-12-14T06:13:39.130956476Z")
    r = run_scan(
        tmp_path, Config(), opts(tmp_path, all_fakes(), offline=True, today=date(2026, 12, 20))
    )
    assert r.errors == []
    assert "Vulnerability database is 6 days old." in r.coverage


def test_trivy_offline_command_skips_updates(tmp_path: Path) -> None:
    tool = ToolInfo("trivy", Path("/bin/trivy"), "0.77.0", False)
    args = TrivyAdapter(offline=True, cache_dir=tmp_path / "tc").command(tool, tmp_path, tmp_path)
    for flag in (
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--skip-vex-repo-update",
        "--offline-scan",
        "--skip-version-check",
    ):
        assert flag in args
    assert args[args.index("--cache-dir") + 1] == str(tmp_path / "tc")
    online = TrivyAdapter().command(tool, tmp_path, tmp_path)
    assert "--skip-db-update" not in online and "--offline-scan" not in online


def test_trivy_gets_config_excludes(tmp_path: Path) -> None:
    tool = ToolInfo("trivy", Path("/bin/trivy"), "0.77.0", False)
    args = TrivyAdapter(skip=["vendor/**"]).command(tool, tmp_path, tmp_path)
    assert args[args.index("--skip-dirs") + 1] == "vendor/**"
    assert args[args.index("--skip-files") + 1] == "vendor/**"
    assert "secret" not in " ".join(args)


def test_bandit_gets_the_same_excludes_as_our_checks(tmp_path: Path) -> None:
    from trustbutaudit.personal_data import SKIP_DIRS

    tool = ToolInfo("bandit", Path(sys.executable), "1.9.4", False)
    args = BanditAdapter(exclude=["vendor/**"], skip_dirs=SKIP_DIRS).command(
        tool, tmp_path, tmp_path
    )
    patterns = args[args.index("-x") + 1].split(",")
    assert f"{tmp_path}/tests/*" in patterns and f"{tmp_path}/*/tests/*" in patterns
    assert f"{tmp_path}/*/migrations/*" in patterns and f"{tmp_path}/.venv/*" in patterns
    assert f"{tmp_path}/vendor/**" in patterns
    bare = BanditAdapter().command(tool, tmp_path, tmp_path)
    assert "-x" in bare


def test_bandit_really_skips_tests(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text("assert 1\n")
    (tmp_path / "pkg" / "tests").mkdir(parents=True)
    (tmp_path / "pkg" / "tests" / "test_b.py").write_text("assert 1\n")
    (tmp_path / "app.py").write_text("assert 1\n")
    r = run_scan(tmp_path, Config(), opts(tmp_path, only={"code"}))
    assert r.errors == []
    assert [f.location.path for f in r.findings] == ["app.py"]


def test_default_adapters_secret_scan_keeps_tests(tmp_path: Path) -> None:
    adapters = scan.default_adapters(Config(exclude=["vendor/**"]), opts(tmp_path), tmp_path)
    names = [a.name for a in adapters]
    assert names == ["gitleaks", "trivy", "bandit", "privacy"]
    gl = adapters[0]
    assert isinstance(gl, GitleaksAdapter)
    args = gl.command(ToolInfo("gitleaks", Path("/bin/gitleaks"), "8", False), tmp_path, tmp_path)
    assert "tests" not in " ".join(args) and "vendor" not in " ".join(args)


def test_failed_scanner_names_match_baseline_names() -> None:
    from trustbutaudit.baseline import scanner_for_id

    assert {scanner_for_id(i) for i in ("SECRET", "CVE-1", "BANDIT-B1", "PD001")} == {
        a.name for a in all_fakes()
    }
    assert {a.name for a in scan.default_adapters(Config(), opts(), Path("."))} == set(
        scan.ALL_SCANNERS
    )


# --- command line ----------------------------------------------------------


def test_unknown_config_key_is_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(repo_with_config(tmp_path, "fail_onn: high"))]) == 2
    assert "fail_onn" in capsys.readouterr().err


def test_unknown_scanner_in_config_is_exit_2(tmp_path: Path) -> None:
    assert main(["scan", str(repo_with_config(tmp_path, "required_scanners: [opengrep]"))]) == 2


def test_cli_option_beats_config(tmp_path: Path, fakes: dict[str, list[Any]]) -> None:
    fakes["privacy"].append(finding("PD001", "medium", "high"))
    repo = repo_with_config(tmp_path, "fail_on: medium\n")
    assert main(["scan", str(repo)]) == 1
    assert main(["scan", str(repo), "--fail-on", "high"]) == 0
    repo2 = repo_with_config(tmp_path / "two", "fail_on: critical\n")
    assert main(["scan", str(repo2), "--fail-on", "low"]) == 1


def test_scan_exit_codes_through_main(tmp_path: Path, fakes: dict[str, list[Any]]) -> None:
    assert main(["scan", str(tmp_path)]) == 0
    fakes["_missing"].append("trivy")
    assert main(["scan", str(tmp_path)]) == 3
    assert main(["scan", str(tmp_path), "--only", "secrets,code"]) == 0


@pytest.mark.parametrize("fmt", ["sarif", "markdown"])
def test_later_formats_are_not_available_yet(
    tmp_path: Path, fmt: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["scan", str(tmp_path), "--format", fmt]) == 2
    assert "not available yet" in capsys.readouterr().err


def test_rules_option_is_not_available_yet(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["scan", str(tmp_path), "--rules", str(tmp_path)]) == 2
    assert "not available yet" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["scan", "{tmp}", "--only", "secrets,typo"],
        ["scan", "{tmp}", "--fail-on", "severe"],
        ["scan", "{tmp}/does-not-exist"],
        ["frobnicate"],
        [],
    ],
)
def test_wrong_usage_is_exit_2(tmp_path: Path, argv: list[str]) -> None:
    assert main([a.replace("{tmp}", str(tmp_path)) for a in argv]) == 2


def test_json_output_to_file_and_progress_on_stderr(
    tmp_path: Path, fakes: dict[str, list[Any]], capsys: pytest.CaptureFixture[str]
) -> None:
    fakes["privacy"].append(finding())
    out = tmp_path / "report.json"
    assert main(["scan", str(tmp_path), "--format", "json", "--output", str(out)]) == 1
    data = json.loads(out.read_text())
    assert data["schema_version"] == 1 and data["findings"][0]["id"] == "PD001"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "privacy" in captured.err  # progress lines


def test_terminal_report_goes_to_stdout(
    tmp_path: Path, fakes: dict[str, list[Any]], capsys: pytest.CaptureFixture[str]
) -> None:
    fakes["gitleaks"].append(finding("SECRET", "critical", "high", category="secret"))
    assert main(["scan", str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert "SECRET" in captured.out and "started" not in captured.out
    assert captured.out.rstrip().endswith(cli.FOOTER)


def test_all_shows_low_confidence(
    tmp_path: Path, fakes: dict[str, list[Any]], capsys: pytest.CaptureFixture[str]
) -> None:
    fakes["bandit"].append(finding("BANDIT-B101", "low", "low", category="code"))
    main(["scan", str(tmp_path)])
    assert "BANDIT-B101" not in capsys.readouterr().out
    main(["scan", str(tmp_path), "--all"])
    assert "BANDIT-B101" in capsys.readouterr().out


def test_baseline_accept_requires_reason() -> None:
    assert main(["baseline", "accept", "v1:9f", "--reason", ""]) == 2


def test_baseline_create_then_scan_is_clean(
    tmp_path: Path, fakes: dict[str, list[Any]], capsys: pytest.CaptureFixture[str]
) -> None:
    fakes["gitleaks"].append(finding("SECRET", "critical", "high", category="secret", fp="v1:s"))
    fakes["privacy"].append(finding("PD001", fp="v1:p"))
    assert main(["scan", str(tmp_path)]) == 1
    assert main(["baseline", "create", str(tmp_path)]) == 0
    err = capsys.readouterr().err
    assert "secret" in err.lower() and "replace" in err.lower()
    data = json.loads((tmp_path / BASELINE_PATH).read_text())
    assert {e["fingerprint"] for e in data["entries"]} == {"v1:s", "v1:p"}
    assert data["checks"] == {"PD001": 1, "PD002": 1}
    assert main(["scan", str(tmp_path)]) == 0
    # A second create would throw away the recorded reasons.
    before = (tmp_path / BASELINE_PATH).read_text()
    assert main(["baseline", "create", str(tmp_path)]) == 2
    assert "baseline update" in capsys.readouterr().err
    assert (tmp_path / BASELINE_PATH).read_text() == before


def test_baseline_update_drops_fixed_and_keeps_reasons(
    tmp_path: Path, fakes: dict[str, list[Any]]
) -> None:
    entries = [
        BaselineEntry("v1:keep", "PD001", "a.py", "agreed with legal"),
        BaselineEntry("v1:gone", "PD001", "b.py", "existing"),
    ]
    save_baseline(Baseline(1, {"PD001": 1}, entries), tmp_path / BASELINE_PATH)
    fakes["privacy"].extend([finding("PD001", fp="v1:keep"), finding("PD002", fp="v1:added")])
    assert main(["baseline", "update", str(tmp_path)]) == 0
    data = json.loads((tmp_path / BASELINE_PATH).read_text())
    by_fp = {e["fingerprint"]: e["reason"] for e in data["entries"]}
    assert by_fp == {"v1:keep": "agreed with legal", "v1:added": "existing"}


def test_baseline_accept_one_finding(tmp_path: Path, fakes: dict[str, list[Any]]) -> None:
    fakes["privacy"].append(finding("PD001", fp="v1:9fabc"))
    argv = ["baseline", "accept", "v1:9f", "--reason", "masked upstream", str(tmp_path)]
    assert main([*argv, "--expires", "2999-01-31"]) == 0
    data = json.loads((tmp_path / BASELINE_PATH).read_text())
    assert data["entries"][0]["reason"] == "masked upstream"
    assert data["entries"][0]["expires"] == "2999-01-31"
    assert main(["scan", str(tmp_path)]) == 0
    assert main(["baseline", "accept", "v1:zz", "--reason", "x", str(tmp_path)]) == 2
    assert main([*argv, "--expires", "soon"]) == 2


def test_explain_known_and_unknown_check(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", "PD002"]) == 0
    out = capsys.readouterr().out
    assert "PD002" in out and "AI model" in out and "sanitizers" in out
    assert main(["explain", "pd001"]) == 0
    assert main(["explain", "PD999"]) == 2
    assert "PD001" in capsys.readouterr().err


def test_doctor_lists_missing_scanners(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["doctor"])
    out = capsys.readouterr().out
    assert code == 3
    assert "gitleaks" in out and "trivy" in out and "not installed" in out
    assert "Secrets" in out and "would not be checked" in out
    assert "bandit" in out and "privacy" in out


def test_doctor_shows_trivy_db_age(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_trivy_db(tmp_path / "trivy-cache", "2026-12-01T00:00:00Z")
    main(["doctor"])
    assert "Vulnerability database is" in capsys.readouterr().out


def test_tools_install_in_ci_never_prompts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    lock, blobs = fake_lock()
    fetched: list[str] = []

    def fetch(url: str) -> bytes:
        fetched.append(url)
        return blobs[url]

    monkeypatch.setattr(cli, "load_lock", lambda: lock)
    monkeypatch.setattr(cli, "default_fetch", fetch)
    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(cli, "_stdin_is_terminal", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("prompted in CI"))
    assert main(["tools", "install"]) == 0
    assert fetched == ["https://example.invalid/gitleaks", "https://example.invalid/trivy"]
    assert (tmp_path / "tool-cache" / "gitleaks" / "8.30.1" / "gitleaks").exists()
    assert not (tmp_path / "tool-cache" / "opengrep").exists()
    # Already installed and verified: nothing is downloaded again.
    fetched.clear()
    assert main(["tools", "install"]) == 0 and fetched == []
    assert main(["tools", "verify"]) == 0
    main(["tools", "list"])
    out = capsys.readouterr().out
    assert "opengrep" in out and "not used yet" in out


def test_tools_install_asks_on_a_laptop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lock, blobs = fake_lock()
    monkeypatch.setattr(cli, "load_lock", lambda: lock)
    monkeypatch.setattr(cli, "_stdin_is_terminal", lambda: True)
    prompts: list[str] = []

    def answer(prompt: str = "") -> str:
        prompts.append(prompt)
        return "n"

    monkeypatch.setattr("builtins.input", answer)
    assert main(["tools", "install"]) == 3
    assert prompts and "8.30.1" in prompts[0]
    assert not (tmp_path / "tool-cache").exists()
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    monkeypatch.setattr(cli, "default_fetch", lambda url: blobs[url])
    assert main(["tools", "install"]) == 0


def test_tools_install_checksum_mismatch_is_exit_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock, _ = fake_lock()
    monkeypatch.setattr(cli, "load_lock", lambda: lock)
    monkeypatch.setattr(cli, "_stdin_is_terminal", lambda: False)
    monkeypatch.setattr(cli, "default_fetch", lambda url: b"tampered")
    assert main(["tools", "install"]) == 3


def test_tools_verify_fails_after_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    lock = install_fakes(tmp_path / "tool-cache")
    monkeypatch.setattr(cli, "load_lock", lambda: lock)
    assert main(["tools", "verify"]) == 0
    (tmp_path / "tool-cache" / "trivy" / "0.77.0" / "trivy").write_bytes(b"evil")
    assert main(["tools", "verify"]) == 3
    assert "trivy" in capsys.readouterr().out


def test_tests_never_touch_the_real_cache() -> None:
    assert cli.cache_dir() != toolchain.cache_dir()


# --- integration: real scanners, skipped when not installed ----------------


def _real_tool(name: str) -> ToolInfo | None:
    lock = toolchain.load_lock()
    path = toolchain.verified_path(name, lock, toolchain.cache_dir())
    return ToolInfo(name, path, str(lock[name]["version"]), False) if path else None


@pytest.mark.integration
def test_real_gitleaks_finds_a_fake_key(tmp_path: Path) -> None:
    tool = _real_tool("gitleaks")
    if tool is None:
        scanner_missing("gitleaks is not installed (trustbutaudit tools install)")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "conf.py").write_text(
        'aws_access_key_id = "AKIA' + "QWERTYUIOPASDFGH" + '"\n'
    )
    r = run_scan(
        tmp_path,
        Config(),
        opts(tmp_path, [GitleaksAdapter()], tools={"gitleaks": tool}, only={"secrets"}),
    )
    assert r.errors == []
    assert any(f.location.path == "tests/conf.py" for f in r.findings)


@pytest.mark.integration
def test_real_gitleaks_skips_generated_folders_but_not_tests(tmp_path: Path) -> None:
    tool = _real_tool("gitleaks")
    if tool is None:
        scanner_missing("gitleaks is not installed (trustbutaudit tools install)")
    secret = 'aws_access_key_id = "AKIA' + "QWERTYUIOPASDFGH" + '"\n'
    skipped = ("pkg/__pycache__/x.pyc", ".venv/lib/a.py", "node_modules/m/i.js")
    kept = ("tests/test_a.py", "pkg/app.py")
    for rel in (*skipped, *kept):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(secret)
    r = run_scan(
        tmp_path,
        Config(),
        opts(tmp_path, [GitleaksAdapter()], tools={"gitleaks": tool}, only={"secrets"}),
    )
    assert r.errors == []
    assert {f.location.path for f in r.findings} == set(kept)


@pytest.mark.integration
def test_real_trivy_offline_runs_or_says_why(tmp_path: Path) -> None:
    tool = _real_tool("trivy")
    if tool is None:
        scanner_missing("trivy is not installed (trustbutaudit tools install)")
    o = opts(
        tmp_path,
        tools={"trivy": tool},
        only={"misconfig"},
        offline=True,
        trivy_cache=REAL_TRIVY_CACHE(),
    )
    r = run_scan(tmp_path, Config(), o)
    assert r.errors == [] or "database" in r.errors[0].detail


def test_scanner_error_type_is_reused() -> None:
    assert isinstance(missing("x"), ScannerError)


def test_privacy_adapter_keeps_not_parsed() -> None:
    from trustbutaudit.adapters.privacy import PrivacyAdapter

    a = PrivacyAdapter([], [], {}, [])
    raw = json.dumps({"findings": [], "not_parsed": [["x.py", "syntax error"]]}).encode()
    assert a.parse(raw, Path(".")) == [] and a.not_parsed == [("x.py", "syntax error")]
    # Older output without the key still parses.
    assert a.parse(b'{"findings": []}', Path(".")) == [] and a.not_parsed == []
    with pytest.raises(ValueError):
        a.parse(b'{"findings": [], "not_parsed": [["x.py"]]}', Path("."))


def test_unexpected_error_is_exit_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("disk on fire \x1b[31m red")

    monkeypatch.setattr(scan, "run_scan", boom)
    assert main(["scan", str(tmp_path)]) == 3
    err = capsys.readouterr().err
    assert "disk on fire" in err and "\x1b" not in err and len(err.strip().splitlines()) == 1


def test_baseline_without_action_is_exit_2() -> None:
    assert main(["baseline"]) == 2


@pytest.mark.integration
def test_real_gitleaks_ignores_repo_settings(tmp_path: Path) -> None:
    tool = _real_tool("gitleaks")
    if tool is None:
        scanner_missing("gitleaks is not installed")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "conf.py").write_text('aws_access_key_id = "AKIA' + "QWERTYUIOPASDFGH" + '"\n')
    (repo / ".gitleaks.toml").write_text("")  # would mean: no rules at all
    for guess in ("conf.py", f"{repo}/conf.py", f"{repo.resolve()}/conf.py"):
        with (repo / ".gitleaksignore").open("a") as f:
            f.write(f"{guess}:aws-access-token:1\n")
    r = run_scan(
        repo,
        Config(),
        opts(tmp_path, [GitleaksAdapter()], tools={"gitleaks": tool}, only={"secrets"}),
    )
    assert r.errors == []
    assert [f.location.path for f in r.findings] == ["conf.py"]
    assert r.repo_scanner_settings == [".gitleaks.toml", ".gitleaksignore"]


def test_scanner_missing_skips_or_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TRUSTBUTAUDIT_REQUIRE_SCANNERS", raising=False)
    with pytest.raises(pytest.skip.Exception):
        scanner_missing("gitleaks is not installed")
    monkeypatch.setenv("TRUSTBUTAUDIT_REQUIRE_SCANNERS", "1")
    with pytest.raises(pytest.fail.Exception, match="must be there"):
        scanner_missing("gitleaks is not installed")


def test_version_flag_prints_the_package_version(capsys: pytest.CaptureFixture[str]) -> None:
    from importlib.metadata import version

    assert cli.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == f"trustbutaudit {version('trustbutaudit')}"


NO_MODELS = "No Django, Pydantic, dataclass, SQLAlchemy or SQLModel models found"
NO_FIELDS = "No personal data fields found in"


def test_coverage_says_when_no_models_were_found(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def f(customer):\n    print(customer.email)\n")
    r = run_scan(tmp_path, Config(), opts(tmp_path, only={"privacy"}))
    assert r.errors == []
    assert any(NO_MODELS in c and "Plain dicts are not read yet" in c for c in r.coverage)
    assert not any(NO_FIELDS in c for c in r.coverage)


def test_coverage_says_when_models_hold_no_personal_fields(tmp_path: Path) -> None:
    (tmp_path / "models.py").write_text(
        "from django.db import models\n\n"
        "class Invoice(models.Model):\n"
        "    total = models.IntegerField()\n\n"
        "class Product(models.Model):\n"
        "    sku = models.CharField(max_length=20)\n"
    )
    r = run_scan(tmp_path, Config(), opts(tmp_path, only={"privacy"}))
    assert any("No personal data fields found in 2 model classes." in c for c in r.coverage)
    assert any("personal_data.add" in c for c in r.coverage)
    assert not any(NO_MODELS in c for c in r.coverage)


def test_no_model_note_when_personal_fields_exist(tmp_path: Path) -> None:
    (tmp_path / "models.py").write_text(
        "from pydantic import BaseModel\n\nclass Customer(BaseModel):\n    email: str\n"
    )
    r = run_scan(tmp_path, Config(), opts(tmp_path, only={"privacy"}))
    assert not any(NO_MODELS in c or NO_FIELDS in c for c in r.coverage)


def test_no_model_note_when_privacy_is_left_out(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n")
    r = run_scan(tmp_path, Config(), opts(tmp_path, only={"code"}))
    assert not any(NO_MODELS in c for c in r.coverage)
