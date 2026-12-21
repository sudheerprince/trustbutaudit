"""The personal data index: a static scan for model fields that hold personal data.

Uses only ``ast``. Scanned code is never imported or run.
"""

from __future__ import annotations

import ast
import fnmatch
import os
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from trustbutaudit.findings import CONFIDENCE_ORDER, Confidence

MAX_FILE_BYTES = 2 * 1024 * 1024
SKIP_DIRS = frozenset(
    {
        "tests",
        "test",
        "migrations",
        ".venv",
        "venv",
        "env",
        ".git",
        "node_modules",
        "site-packages",
        "__pycache__",
    }
)
_WORD_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


@dataclass(frozen=True)
class PersonalField:
    class_name: str
    field: str
    category: str
    confidence: Confidence
    path: str
    line: int


@dataclass
class PersonalDataIndex:
    fields: list[PersonalField] = field(default_factory=list)
    not_parsed: list[tuple[str, str]] = field(default_factory=list)
    # Django, Pydantic, dataclass, SQLAlchemy and SQLModel models seen, with or
    # without personal fields.
    model_classes: int = 0


def load_vocab() -> dict[str, Any]:
    text = (resources.files("trustbutaudit") / "data" / "personal_data.yml").read_text(
        encoding="utf-8"
    )
    data = yaml.safe_load(text)
    return data if isinstance(data, dict) else {}


def split_words(name: str) -> list[str]:
    """Split ``phoneNumber`` or ``phone_number`` into ``["phone", "number"]``."""
    return [w.lower() for w in _WORD_RE.findall(name)]


def match_field(
    class_name: str, field: str, vocab: dict[str, Any]
) -> tuple[str, Confidence] | None:
    words = split_words(field)
    if any(w in vocab.get("block_words", []) for w in words):
        return None
    ambiguous_blocked = any(w in vocab.get("ambiguous_block_words", []) for w in words)
    person = any(w in vocab.get("person_classes", []) for w in split_words(class_name))
    best: tuple[str, Confidence] | None = None
    for word in words:
        entry = vocab.get("names", {}).get(word)
        if not entry:
            continue
        if entry.get("person_class_only") and not person:
            continue
        if entry.get("ambiguous") and ambiguous_blocked:
            continue
        conf: Confidence = entry["confidence"]
        if best is None or CONFIDENCE_ORDER[conf] > CONFIDENCE_ORDER[best[1]]:
            best = (entry["category"], conf)
    return best


def _last_part(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _is_sqlalchemy_field_marker(node: ast.expr | None) -> bool:
    """True for a ``Column(...)``/``mapped_column(...)`` call or a ``Mapped[...]`` annotation."""
    if isinstance(node, ast.Call):
        return _last_part(node.func) in ("Column", "mapped_column")
    if isinstance(node, ast.Subscript):
        return _last_part(node.value) == "Mapped"
    return False


def _is_model(cls: ast.ClassDef) -> bool:
    """True for a class that declares model fields.

    A bare SQLAlchemy declarative base (``class Base(DeclarativeBase): pass``) is not
    counted: it has no table and no fields, and its subclasses are found through
    ``__tablename__``, ``Column(...)``, ``mapped_column(...)`` or ``Mapped[...]``.
    """
    if any(_last_part(b) in ("Model", "BaseModel", "SQLModel") for b in cls.bases):
        return True
    for dec in cls.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if _last_part(target) == "dataclass":
            return True
    for stmt in cls.body:
        if isinstance(stmt, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == "__tablename__" for t in stmt.targets):
                return True
            if _is_sqlalchemy_field_marker(stmt.value):
                return True
        elif isinstance(stmt, ast.AnnAssign):
            if isinstance(stmt.target, ast.Name) and stmt.target.id == "__tablename__":
                return True
            if _is_sqlalchemy_field_marker(stmt.annotation) or _is_sqlalchemy_field_marker(
                stmt.value
            ):
                return True
    return False


def _class_fields(cls: ast.ClassDef) -> list[tuple[str, int]]:
    found: list[tuple[str, int]] = []
    for stmt in cls.body:
        names: list[str] = []
        if isinstance(stmt, ast.Assign):
            names = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            names = [stmt.target.id]
        for n in names:
            if not n.startswith("_") and n != "Meta":
                found.append((n, stmt.lineno))
    return found


def _excluded(rel: str, exclude: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, pat) for pat in exclude)


def python_files(root: Path, exclude: list[str]) -> list[tuple[Path, str]]:
    """Python files under ``root`` as (full path, posix path relative to root).

    Skips ``SKIP_DIRS``, paths matching ``exclude`` globs and symlinks that point
    outside ``root``. Shared by the index and the flow detector.
    """
    root_real = root.resolve()
    out: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        rel_dir = here.relative_to(root).as_posix()
        kept = []
        for d in sorted(dirnames):
            rel = d if rel_dir == "." else f"{rel_dir}/{d}"
            if d not in SKIP_DIRS and not _excluded(rel, exclude):
                kept.append(d)
        dirnames[:] = kept
        for f in sorted(filenames):
            if not f.endswith(".py"):
                continue
            rel = f if rel_dir == "." else f"{rel_dir}/{f}"
            if _excluded(rel, exclude):
                continue
            full = here / f
            if full.is_symlink() and not full.resolve().is_relative_to(root_real):
                continue
            out.append((full, rel))
    return out


def _scan_file(
    path: Path, rel: str, vocab: dict[str, Any], extra: dict[str, str], ignore: set[str]
) -> tuple[list[PersonalField], int]:
    """Personal fields in one file, and how many model classes it has."""
    tree = ast.parse(path.read_bytes())
    found: list[PersonalField] = []
    models = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef) or not _is_model(node):
            continue
        models += 1
        for name, line in _class_fields(node):
            key = f"{node.name}.{name}"
            if key in ignore:
                continue
            if key in extra:
                found.append(PersonalField(node.name, name, extra[key], "high", rel, line))
                continue
            hit = match_field(node.name, name, vocab)
            if hit:
                found.append(PersonalField(node.name, name, hit[0], hit[1], rel, line))
    return found, models


def build_index(
    root: Path,
    vocab: dict[str, Any],
    extra: dict[str, str],
    ignore: set[str],
    exclude: list[str],
) -> PersonalDataIndex:
    index = PersonalDataIndex()
    for path, rel in python_files(root, exclude):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                index.not_parsed.append((rel, "over 2 MB"))
                continue
            fields, models = _scan_file(path, rel, vocab, extra, ignore)
            index.fields.extend(fields)
            index.model_classes += models
        except SyntaxError as err:
            decode_failed = "codec" in str(err.msg) or "unicode" in str(err.msg)
            index.not_parsed.append((rel, "not utf-8" if decode_failed else "syntax error"))
        except RecursionError:
            index.not_parsed.append((rel, "too deeply nested to check"))
        except (ValueError, MemoryError):
            index.not_parsed.append((rel, "syntax error"))
        except OSError:
            index.not_parsed.append((rel, "unreadable"))
    return index
