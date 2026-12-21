"""One scan from start to end: config, scanners, merge, baseline, coverage.

`run_scan` picks the scanners for the areas asked for, finds a safe copy of
each, runs them in parallel, merges and ranks the findings, applies the
baseline and works out what was not checked. `exit_code` turns the result into
the exit code of design section 13.

Tests inject fake adapters and tools through `ScanOptions.adapters` and
`ScanOptions.tools`, so no real Gitleaks or Trivy is needed.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from importlib import metadata
from pathlib import Path

from trustbutaudit import gitutil
from trustbutaudit.adapters.bandit import BanditAdapter
from trustbutaudit.adapters.base import Adapter
from trustbutaudit.adapters.gitleaks import GitleaksAdapter
from trustbutaudit.adapters.privacy import PrivacyAdapter
from trustbutaudit.adapters.trivy import TrivyAdapter
from trustbutaudit.baseline import (
    BASELINE_PATH,
    Baseline,
    BaselineEntry,
    apply_baseline,
    load_baseline,
    scanner_for_id,
)
from trustbutaudit.checks import CHECKS
from trustbutaudit.config import ALL_SCANNERS, AREA_SCANNERS, Config, ConfigError, FailOn
from trustbutaudit.findings import CONFIDENCE_ORDER, SEVERITY_ORDER, Finding
from trustbutaudit.personal_data import SKIP_DIRS, python_files
from trustbutaudit.pipeline import merge, rank
from trustbutaudit.runner import ScannerError, run_all
from trustbutaudit.toolchain import Lock, ToolInfo, cache_dir, check_cached, load_lock, system_tool

__all__ = ["ALL_SCANNERS", "ScanOptions", "ScanReport", "exit_code", "run_scan"]

# What each scanner covers, in words a reader knows.
AREA_NAMES: dict[str, str] = {
    "gitleaks": "Secrets",
    "trivy": "Packages and configuration",
    "bandit": "Python code",
    "privacy": "Privacy and AI",
}
# A repository's own scanner settings could hide findings (design section 13).
# They are never used (ruling R15); the report lists the ones present.
REPO_SCANNER_SETTINGS = (
    ".gitleaks.toml",
    ".gitleaksignore",
    ".bandit",
    "trivy.yaml",
    ".trivyignore",
    ".trivyignore.yaml",
)
_LIST_LIMIT = 10


@dataclass
class ScanOptions:
    only: set[str] | None = None  # areas from --only; None means all
    base: str | None = None
    offline: bool = False
    system_tools: bool = False
    timeout: float = 600
    today: date | None = None
    progress: Callable[[str], None] = lambda s: None
    # Where pinned scanners are cached, and the lock. None means the defaults.
    cache: Path | None = None
    lock: Lock | None = None
    # Trivy's cache folder, where its vulnerability database lives.
    trivy_cache: Path | None = None
    # Injection points for tests. None means the real adapters and tool lookup.
    adapters: list[Adapter] | None = None
    tools: dict[str, ToolInfo | None] | None = None


@dataclass
class ScanReport:
    findings: list[Finding] = field(default_factory=list)
    errors: list[ScannerError] = field(default_factory=list)
    fixed: list[BaselineEntry] = field(default_factory=list)
    newly_accepted: list[BaselineEntry] = field(default_factory=list)
    coverage: list[str] = field(default_factory=list)
    not_parsed: list[tuple[str, str]] = field(default_factory=list)
    repo_scanner_settings: list[str] = field(default_factory=list)
    tool_versions: dict[str, str] = field(default_factory=dict)
    # Scanners whose failure makes the scan incomplete (exit code 3).
    required: set[str] = field(default_factory=set)
    # Fingerprints of new dependency findings on lockfiles this change did
    # not touch (--base). They are shown as a warning and do not fail.
    not_blocking: list[str] = field(default_factory=list)


def trivy_cache_dir() -> Path:
    """Trivy's own default cache folder (where `trivy` keeps its database)."""
    env = os.environ.get("TRIVY_CACHE_DIR")
    if env:
        return Path(env)
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "trivy"
    xdg = os.environ.get("XDG_CACHE_HOME")
    return (Path(xdg) if xdg else Path.home() / ".cache") / "trivy"


_TIMESTAMP = re.compile(r"^(\d{4}-\d{2}-\d{2})T")


def trivy_db_date(trivy_cache: Path) -> date | None:
    """The day Trivy's vulnerability database was built, from its metadata file."""
    try:
        data = json.loads((trivy_cache / "db" / "metadata.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    updated = data.get("UpdatedAt") if isinstance(data, dict) else None
    match = _TIMESTAMP.match(updated) if isinstance(updated, str) else None
    if not match:
        return None
    try:
        return datetime.strptime(match.group(1), "%Y-%m-%d").date()
    except ValueError:
        return None


def db_age_line(built: date, today: date) -> str:
    days = (today - built).days
    if days <= 0:
        return "Vulnerability database is from today."
    return f"Vulnerability database is {days} day{'s' if days != 1 else ''} old."


def _package_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "unknown"


def default_adapters(cfg: Config, opts: ScanOptions, root: Path) -> list[Adapter]:
    """The real adapters. The secret scan does not skip tests; Bandit skips what our checks skip."""
    return [
        GitleaksAdapter(),
        TrivyAdapter(
            offline=opts.offline,
            skip=cfg.exclude,
            cache_dir=opts.trivy_cache or trivy_cache_dir(),
        ),
        BanditAdapter(exclude=cfg.exclude, skip_dirs=SKIP_DIRS),
        PrivacyAdapter(
            sanitizers=cfg.sanitizers,
            exclude=cfg.exclude,
            extra=cfg.personal_data_add,
            ignore=cfg.personal_data_ignore,
        ),
    ]


def resolve_tools(
    names: list[str], opts: ScanOptions
) -> tuple[dict[str, ToolInfo], list[ScannerError]]:
    """Find each scanner. Pinned scanners are used only when their SHA-256 still matches."""
    found: dict[str, ToolInfo] = {}
    errors: list[ScannerError] = []
    lock: Lock | None = opts.lock
    cache = opts.cache or cache_dir()
    for name in names:
        if name == "bandit":
            found[name] = ToolInfo(name, Path(sys.executable), _package_version("bandit"), False)
            continue
        if name == "privacy":
            version = _package_version("trustbutaudit")
            found[name] = ToolInfo(name, Path(sys.executable), version, False)
            continue
        if lock is None:
            lock = load_lock()
        if name not in lock:
            errors.append(ScannerError(name, "missing", "is not in toolchain.lock"))
            continue
        path, why = check_cached(name, lock, cache)
        if path is not None:
            found[name] = ToolInfo(name, path, str(lock[name]["version"]), False)
            continue
        if opts.system_tools:
            system = system_tool(name)
            if system is not None:
                found[name] = system
                continue
            why = f"was not found on PATH (--system-tools), and the pinned copy {why}"
        errors.append(ScannerError(name, "missing", why))
    return found, errors


def _selected_scanners(only: set[str] | None) -> list[str]:
    if only is None:
        return list(ALL_SCANNERS)
    wanted = {AREA_SCANNERS[a] for a in only}
    return [s for s in ALL_SCANNERS if s in wanted]


def _load(path: Path) -> Baseline | None:
    try:
        return load_baseline(path)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def _model_lines(privacy: Adapter | None) -> list[str]:
    """Say so when the privacy checks had no personal fields to follow."""
    models = getattr(privacy, "model_classes", None)
    fields = getattr(privacy, "personal_fields", None)
    if models == 0:
        return [
            (
                "No Django, Pydantic, dataclass, SQLAlchemy or SQLModel models found, "
                "so the privacy checks (PD001, PD002) did not know which fields hold "
                "personal data. Plain dicts are not read yet."
            )
        ]
    if isinstance(models, int) and fields == 0:
        return [
            (
                f"No personal data fields found in {models} model "
                f"{'class' if models == 1 else 'classes'}. "
                "If some fields hold personal data under other names, list them under "
                "personal_data.add in .trustbutaudit/config.yml."
            )
        ]
    return []


def _previous_baseline(root: Path, base: str, notes: list[str]) -> Baseline:
    """The baseline at `base`. Absent, unreadable or unknown ref: an empty one (strict)."""
    empty = Baseline(1, {}, [])
    if not gitutil.ref_exists(root, base):
        return empty
    text = gitutil.read_file_at(root, base, BASELINE_PATH.as_posix())
    if text is None:
        return empty
    try:
        with tempfile.TemporaryDirectory(prefix="tba-base-") as d:
            copy = Path(d) / "baseline.json"
            copy.write_text(text, encoding="utf-8")
            loaded = load_baseline(copy)
    except ValueError:
        notes.append(
            f"The baseline file at {base} could not be read, so every accepted entry "
            "is shown as accepted by this change."
        )
        return empty
    return loaded or empty


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _short_list(items: list[tuple[str, str]]) -> list[str]:
    lines = [f"  {path} ({reason})" for path, reason in items[:_LIST_LIMIT]]
    if len(items) > _LIST_LIMIT:
        lines.append(f"  and {len(items) - _LIST_LIMIT} more")
    return lines


def run_scan(root: Path, cfg: Config, opts: ScanOptions) -> ScanReport:
    """Scan `root`. Raises ConfigError for a bad baseline file; scanner failures are reported."""
    root = root.resolve()
    today = opts.today or date.today()
    selected = _selected_scanners(opts.only)
    required = set(cfg.required_scanners) & set(selected)
    baseline = _load(root / BASELINE_PATH)
    notes: list[str] = []

    adapters = opts.adapters if opts.adapters is not None else default_adapters(cfg, opts, root)
    by_name = {a.name: a for a in adapters if a.name in selected}

    errors: list[ScannerError] = []
    names = [n for n in selected if n in by_name]
    for n in selected:
        if n not in by_name:
            errors.append(ScannerError(n, "missing", "no adapter for this scanner"))
    if opts.tools is not None:
        tools = {n: t for n, t in opts.tools.items() if t is not None and n in names}
        errors += [
            ScannerError(n, "missing", "is not installed. Run `trustbutaudit tools install`.")
            for n in names
            if n not in tools
        ]
    else:
        tools, tool_errors = resolve_tools(names, opts)
        errors += tool_errors

    trivy_cache = opts.trivy_cache or trivy_cache_dir()
    if opts.offline and "trivy" in tools and trivy_db_date(trivy_cache) is None:
        del tools["trivy"]
        errors.append(
            ScannerError(
                "trivy",
                "missing",
                "has no vulnerability database, and --offline stops it from downloading "
                "one. Run one scan without --offline first.",
            )
        )

    jobs: list[tuple[Adapter, ToolInfo | None]] = [
        (by_name[n], tools[n]) for n in names if n in tools
    ]
    result = run_all(jobs, root, timeout=opts.timeout, progress=opts.progress)
    errors += result.errors
    errors.sort(key=lambda e: ALL_SCANNERS.index(e.scanner) if e.scanner in ALL_SCANNERS else 99)

    failed = {e.scanner for e in errors} | (set(ALL_SCANNERS) - set(selected))
    previous: Baseline | None = None
    if opts.base is not None:
        if not gitutil.is_repo(root):
            notes.append(
                f"{root.name or root} is not a git repository, so --base {opts.base} "
                "was not used: every new finding counts and every accepted entry is "
                "shown as new."
            )
        elif not gitutil.ref_exists(root, opts.base):
            notes.append(
                f"The base commit {opts.base} was not found (a shallow clone?), so every "
                "new finding counts and every accepted entry is shown as new."
            )
        previous = _previous_baseline(root, opts.base, notes)
    applied = apply_baseline(
        merge(result.findings),
        baseline,
        {cid: info.version for cid, info in CHECKS.items()},
        today,
        failed,
        lambda e: scanner_for_id(e.id),
        previous,
    )
    findings = rank(applied.findings)

    not_blocking: list[str] = []
    if opts.base is not None and gitutil.ref_exists(root, opts.base):
        unknown = False
        for f in findings:
            if f.category != "dependency" or f.status != "new":
                continue
            changed = gitutil.lockfile_changed_since(root, opts.base, f.location.path)
            if changed is False:
                not_blocking.append(f.fingerprint)
            elif changed is None:
                unknown = True
        if unknown:
            notes.append(
                f"Could not tell whether some lockfiles changed since {opts.base}, "
                "so their advisories count as new."
            )

    report = ScanReport(
        findings=findings,
        errors=errors,
        fixed=applied.fixed,
        newly_accepted=applied.newly_accepted,
        required=required,
        not_blocking=not_blocking,
        tool_versions={
            n: t.version + (" (from PATH)" if t.from_system else "") for n, t in tools.items()
        },
        repo_scanner_settings=[s for s in REPO_SCANNER_SETTINGS if (root / s).is_file()],
    )
    privacy = by_name.get("privacy")
    if "privacy" in result.ran and privacy is not None:
        report.not_parsed = list(getattr(privacy, "not_parsed", []))
    _coverage(report, root, cfg, selected, result.ran, privacy, trivy_cache, today)
    report.coverage += notes
    return report


def _coverage(
    report: ScanReport,
    root: Path,
    cfg: Config,
    selected: list[str],
    ran: list[str],
    privacy: Adapter | None,
    trivy_cache: Path,
    today: date,
) -> None:
    errors = {e.scanner: e for e in report.errors}
    lines = report.coverage
    for name in ALL_SCANNERS:
        area = AREA_NAMES[name]
        if name not in selected:
            lines.append(f"{area}: not checked (left out by --only)")
        elif name in errors:
            lines.append(f"{area}: not checked ({name}: {errors[name].kind})")
        elif name in ran:
            lines.append(f"{area}: checked ({name} {report.tool_versions.get(name, '')})".rstrip())
    python_wanted = {"bandit", "privacy"} & set(selected) & set(ran)
    incomplete: list[tuple[str, str]] = list(getattr(privacy, "incomplete", []) or [])
    if python_wanted:
        found = python_files(root, cfg.exclude)
        unchecked = {p for p, _ in report.not_parsed} | {p for p, _ in incomplete}
        count = len([1 for _, rel in found if rel not in unchecked])
        if not found:
            lines.append(
                "No Python files found, so the Python code, privacy and AI checks "
                "had nothing to check."
            )
        elif count == 0:
            lines.append("No Python file could be checked (see the files listed below).")
        else:
            lines.append(f"Python checks looked at {_plural(count, 'Python file')}.")
        if found and "privacy" in ran:
            lines += _model_lines(privacy)
    if report.not_parsed:
        # The reports list the files themselves, from report.not_parsed.
        n = len(report.not_parsed)
        lines.append(
            f"{_plural(n, 'Python file')} could not be parsed and "
            f"{'was' if n == 1 else 'were'} not checked for privacy and AI."
        )
    if "privacy" in ran and incomplete:
        lines.append(f"{_plural(len(incomplete), 'file')} could not be fully checked:")
        lines += _short_list(incomplete)
    if "trivy" in ran:
        built = trivy_db_date(trivy_cache)
        if built is not None:
            lines.append(db_age_line(built, today))


def exit_code(report: ScanReport, fail_on: FailOn, required: set[str]) -> int:
    """3 if a required scanner is missing or failed; else 1 if a new finding is at or above
    `fail_on` with medium or high confidence; else 0."""
    if any(e.scanner in required for e in report.errors):
        return 3
    if fail_on == "none":
        return 0
    limit = SEVERITY_ORDER[fail_on]
    skip = set(report.not_blocking)
    for f in report.findings:
        if (
            f.status in ("new", "expired")
            and CONFIDENCE_ORDER[f.confidence] >= CONFIDENCE_ORDER["medium"]
            and SEVERITY_ORDER[f.severity] >= limit
            and f.fingerprint not in skip
        ):
            return 1
    return 0
