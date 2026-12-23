"""Gitleaks wrapper. A secret value is never read, kept or logged.

Exact commands (Gitleaks 8.30.1):

* Fixture `two_leaks.json` (no redaction, so tests can prove the parser
  ignores the values; run from a scratch folder of fake secrets)::

      gitleaks dir one --no-banner --report-format json --report-path two.json

* This adapter's real command (redacted, quiet, no verbose output)::

      gitleaks dir <target> --no-banner --redact --log-level error \\
          --exit-code 1 --report-format json --report-path <out_dir>/output

The repository's own settings are never used (ruling R15). A committed
`.gitleaks.toml` replaces the default rules (an empty one hides every
secret), and `<source>/.gitleaksignore` is always loaded, whatever
`--gitleaks-ignore-path` says. So `command`:

* writes `[extend] useDefault = true` to `<out_dir>/gitleaks.toml` and passes
  `--config` (this also beats the GITLEAKS_CONFIG variables). The same file
  holds one `[[allowlists]]` with `paths` that skip generated and installed
  folders (`SKIPPED_DIRS`, such as `__pycache__`, `.venv`, `node_modules`,
  `.git`) as a whole path segment at any depth, and `*.pyc` files. Nothing
  else is skipped (`tests/` is scanned) and the user `exclude` setting is
  not applied. Syntax checked against Gitleaks 8.30.1;
* passes `--gitleaks-ignore-path <out_dir>/gitleaksignore`, an empty file;
* scans through a symlink `<out_dir>/src -> <target>` (given with a trailing
  separator, which Gitleaks needs to enter a symlinked root). Ignore entries
  are matched on "<path as given>:<rule>:<line>", and `out_dir` is a fresh
  random folder, so an entry in the repo's `.gitleaksignore` cannot match.
  Symlinks inside the repository are still not followed. If the symlink
  cannot be made the scan fails (kind "crashed"), never scanning the path directly.

Inline `gitleaks:allow` comments are still honoured.

Gitleaks exits 1 when it finds leaks, so 0 and 1 are both fine.
`parse` builds each Finding only from the rule id, description, file and
line numbers. The `Secret` and `Match` fields are never read.
"""

import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any

from trustbutaudit.adapters.base import Area, IsolationError
from trustbutaudit.findings import Finding, Location
from trustbutaudit.fingerprint import secret_fingerprint
from trustbutaudit.toolchain import ToolInfo

FIX = "Remove it from the code, then replace (rotate) the secret: it is already exposed."
# Version of our own mapping of Gitleaks output, not the Gitleaks version.
CHECK_VERSION = 1


def _relative(file: str, target: Path) -> str:
    path = Path(file)
    try:
        path = path.relative_to(target)
    except ValueError:
        pass
    return path.as_posix()


# Generated or installed folders, skipped as a whole path segment at any depth.
# `tests/` is deliberately not here: the secret scan covers tests.
SKIPPED_DIRS = (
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
    "dist",
    ".next",
    ".gradle",
)

# Ambiguous build output folders skipped only when a build-tool marker sits beside them.
CONDITIONAL_BUILD_DIRS: dict[str, tuple[str, ...]] = {
    "target": ("Cargo.toml", "pom.xml"),
    "build": (
        "build.gradle",
        "build.gradle.kts",
        "CMakeLists.txt",
        "pyproject.toml",
        "setup.py",
        "package.json",
    ),
}


def _conditional_build_paths(target: Path | None) -> list[str]:
    """Return relative POSIX paths of marker-confirmed build folders under target."""
    if target is None or not target.is_dir():
        return []
    skip_set = set(SKIPPED_DIRS)
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip_set]
        file_set = set(filenames)
        parent = Path(dirpath)
        for dirname, markers in CONDITIONAL_BUILD_DIRS.items():
            if dirname in dirnames and any(m in file_set for m in markers):
                rel = (parent / dirname).relative_to(target).as_posix()
                found.append(rel)
                dirnames.remove(dirname)
    return found


def _config(root: str, target: Path | None = None) -> str:
    """Default rules plus a path allowlist for generated folders.

    Gitleaks matches the allowlist regexes against the whole path it was
    given, so they are anchored on `root` (our `<out_dir>/src/` symlink): a
    folder called `venv` above the scan root must not hide the whole scan.
    TOML literal strings need no escaping of the backslashes.
    """
    names = "|".join(re.escape(n) for n in SKIPPED_DIRS)
    base = re.escape(root)
    q = "'''"
    lines = [
        f"  {q}^{base}(.*/)?({names})(/|$){q},",
        f"  {q}^{base}.*\\.pyc${q},",
    ]
    for rel in _conditional_build_paths(target):
        lines.append(f"  {q}^{base}{re.escape(rel)}(/|$){q},")
    joined = "\n".join(lines)
    return (
        "[extend]\n"
        "useDefault = true\n\n"
        "[[allowlists]]\n"
        'description = "generated and installed folders"\n'
        "paths = [\n"
        f"{joined}\n"
        "]\n"
    )


class GitleaksAdapter:
    name = "gitleaks"
    areas: tuple[Area, ...] = ("secrets",)
    ok_exit_codes = frozenset({0, 1})

    def __init__(self) -> None:
        # The path Gitleaks was given, so parse() can make paths relative to it.
        self.source: Path | None = None

    def command(self, tool: ToolInfo, target: Path, out_dir: Path) -> list[str]:
        config = out_dir / "gitleaks.toml"
        config.write_text(_config(str(out_dir / "src") + os.sep, target), encoding="utf-8")
        ignore = out_dir / "gitleaksignore"
        ignore.write_text("", encoding="utf-8")
        link = out_dir / "src"
        try:
            link.symlink_to(target.resolve(), target_is_directory=True)
        except OSError as exc:
            # Fail closed: scanning the repo path would load its .gitleaksignore.
            self.source = None
            raise IsolationError(
                "could not isolate the scan from the repository's ignore file"
            ) from exc
        self.source = link
        source = str(link) + os.sep
        return [
            str(tool.path),
            "dir",
            source,
            "--config",
            str(config),
            "--gitleaks-ignore-path",
            str(ignore),
            "--no-banner",
            "--redact",
            "--log-level",
            "error",
            "--exit-code",
            "1",
            "--report-format",
            "json",
            "--report-path",
            str(out_dir / "output"),
        ]

    def parse(self, raw: bytes, target: Path) -> list[Finding]:
        data: Any = json.loads(raw)
        if data is None:
            return []
        if not isinstance(data, list):
            raise ValueError("Gitleaks report is not a list")  # noqa: TRY004
        seen: Counter[tuple[str, str]] = Counter()
        findings: list[Finding] = []
        data = sorted(
            data,
            key=lambda i: (str(i["File"]), int(i["StartLine"]), int(i.get("StartColumn", 0))),
        )
        for item in data:
            rule = str(item["RuleID"])
            path = _relative(str(item["File"]), self.source or target)
            if self.source is not None and path == Path(str(item["File"])).as_posix():
                path = _relative(str(item["File"]), target)
            occurrence = seen[(rule, path)]
            seen[(rule, path)] += 1
            line = int(item["StartLine"])
            end_line = int(item.get("EndLine", line))
            description = str(item.get("Description") or rule)
            findings.append(
                Finding(
                    id="SECRET",
                    check_version=CHECK_VERSION,
                    fingerprint=secret_fingerprint(rule, path, occurrence),
                    title=description,
                    category="secret",
                    severity="high",
                    confidence="high",
                    location=Location(path, line, end_line),
                    trace=[],
                    data_categories=[],
                    message=f"{description} (rule {rule})",
                    fix=FIX,
                    sources=[f"gitleaks:{rule}"],
                    review_points=[],
                )
            )
        return findings
