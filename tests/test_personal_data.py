from pathlib import Path

import pytest

from trustbutaudit.personal_data import build_index, load_vocab, match_field, split_words

V = load_vocab()
SAMPLES = Path(__file__).parent / "samples" / "index"
MODEL_WITH_EMAIL = (
    "class User:\n    pass\n\nfrom django.db import models\n\n"
    "class Customer(models.Model):\n    email = 1\n"
)


def test_split_words():
    assert split_words("phoneNumber") == split_words("phone_number") == ["phone", "number"]


def test_whole_words_only():
    assert match_field("Customer", "customer_email", V)[0] == "contact"
    assert match_field("Customer", "emailer", V) is None


def test_block_words():
    assert match_field("Product", "email_template", V) is None
    assert match_field("Device", "phone_model", V) is None


def test_low_confidence_name_needs_person_class():
    assert match_field("Product", "name", V) is None
    assert match_field("Customer", "name", V) == ("identity", "low")


def test_highest_confidence_wins():
    assert match_field("Customer", "name_email", V) == ("contact", "high")


def test_vocab_categories_and_words():
    cats = {e["category"] for e in V["names"].values()}
    assert cats == {
        "contact",
        "identity",
        "government_id",
        "financial",
        "health",
        "location",
        "child",
    }
    required = [
        "email",
        "phone",
        "mobile",
        "address",
        "pincode",
        "dob",
        "birth",
        "aadhaar",
        "pan",
        "passport",
        "voter",
        "ifsc",
        "account",
        "card",
        "upi",
        "salary",
        "diagnosis",
        "health",
        "medical",
        "blood",
        "location",
        "latitude",
        "longitude",
        "ip",
        "name",
        "guardian",
        "parent",
        "minor",
        "child",
    ]
    assert all(w in V["names"] for w in required)


def test_finds_django_pydantic_and_dataclass_fields():
    idx = build_index(SAMPLES, V, {}, set(), [])
    found = {(f.class_name, f.field) for f in idx.fields}
    assert found == {
        ("Customer", "email"),
        ("Patient", "aadhaar_number"),
        ("Patient", "diagnosis"),
        ("Employee", "phoneNumber"),
        ("Employee", "salary"),
    }
    assert all(f.path == "models.py" for f in idx.fields)
    email = next(f for f in idx.fields if f.field == "email")
    assert (email.category, email.confidence, email.line) == ("contact", "high", 8)


SQLALCHEMY_MODELS = """
from sqlalchemy import Column, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlmodel import SQLModel


class Base(DeclarativeBase):
    pass


class Customer(Base):
    __tablename__ = "customers"
    email: Mapped[str] = mapped_column(String(200))
    phone: Mapped[str]


class Patient(Base):
    __tablename__ = "patients"
    diagnosis = Column(String)


class Hero(SQLModel, table=True):
    email: str
"""


def test_finds_sqlalchemy_and_sqlmodel_fields(tmp_path):
    """SQLAlchemy and SQLModel classes are recognized as models, not just Django/Pydantic/dataclass."""
    (tmp_path / "models.py").write_text(SQLALCHEMY_MODELS)
    idx = build_index(tmp_path, V, {}, set(), [])
    found = {(f.class_name, f.field) for f in idx.fields}
    assert found == {
        ("Customer", "email"),
        ("Customer", "phone"),
        ("Patient", "diagnosis"),
        ("Hero", "email"),
    }
    assert not any(f.field == "__tablename__" for f in idx.fields)
    # Customer, Patient and Hero; the bare declarative Base is not a model.
    assert idx.model_classes == 3


def test_config_add_and_ignore():
    idx = build_index(SAMPLES, V, {"Customer.loyalty_ref": "contact"}, {"Employee.salary"}, [])
    found = {(f.class_name, f.field): f for f in idx.fields}
    assert found[("Customer", "loyalty_ref")].confidence == "high"
    assert found[("Customer", "loyalty_ref")].category == "contact"
    assert ("Employee", "salary") not in found


def test_bad_files_are_listed_not_fatal(tmp_path):
    (tmp_path / "broken.py").write_text("def (:\n")
    (tmp_path / "latin.py").write_bytes(b"x = '\xff'\n")
    (tmp_path / "ok.py").write_text(MODEL_WITH_EMAIL)
    idx = build_index(tmp_path, V, {}, set(), [])
    assert {p for p, _ in idx.not_parsed} == {"broken.py", "latin.py"} and idx.fields
    assert dict(idx.not_parsed)["latin.py"] == "not utf-8"


def test_too_deeply_nested_file_is_listed(tmp_path):
    (tmp_path / "deep.py").write_text("x = 1" + "+1" * 200000 + "\n")
    (tmp_path / "ok.py").write_text(MODEL_WITH_EMAIL)
    idx = build_index(tmp_path, V, {}, set(), [])
    assert idx.not_parsed == [("deep.py", "too deeply nested to check")] and idx.fields


def test_big_file_listed(tmp_path):
    (tmp_path / "big.py").write_text("#" * (2 * 1024 * 1024 + 1))
    idx = build_index(tmp_path, V, {}, set(), [])
    assert idx.not_parsed == [("big.py", "over 2 MB")]


def test_symlink_outside_repo_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "m.py").write_text(MODEL_WITH_EMAIL)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "link.py").symlink_to(outside / "m.py")
    (repo / "linkdir").symlink_to(outside, target_is_directory=True)
    idx = build_index(repo, V, {}, set(), [])
    assert idx.fields == [] and idx.not_parsed == []


def test_skips_tests_migrations_and_venvs(tmp_path):
    for d in ("tests", "migrations", ".venv", "node_modules", "app/test", "gen"):
        (tmp_path / d).mkdir(parents=True)
        (tmp_path / d / "m.py").write_text(MODEL_WITH_EMAIL)
    (tmp_path / "app" / "m.py").write_text(MODEL_WITH_EMAIL)
    idx = build_index(tmp_path, V, {}, set(), ["gen/*"])
    assert [f.path for f in idx.fields] == ["app/m.py"]


def test_never_imports_scanned_code(tmp_path):
    (tmp_path / "boom.py").write_text("raise SystemExit('imported!')\nclass User:\n    email = 1\n")
    build_index(tmp_path, V, {}, set(), [])


@pytest.mark.parametrize(
    "field",
    [
        "pan_zoom",
        "pan_offset",
        "minor_version",
        "parent_id",
        "account_id",
        "account_status",
        "card_color",
        "location_id",
        "ip_version",
        "account_type",
        "card_template",
    ],
)
def test_common_code_is_not_flagged(field):
    assert match_field("Category", field, V) is None


def test_intended_matches_are_pinned():
    assert match_field("Category", "ip_address", V)[0] == "location"
    assert match_field("Customer", "parent_name", V) == ("child", "low")
    assert match_field("Category", "parent_name", V) is None
    assert match_field("Customer", "pan", V)[0] == "government_id"
    assert match_field("Customer", "account_number", V)[0] == "financial"


def test_bom_and_coding_cookie_files_parse(tmp_path):
    (tmp_path / "bom.py").write_bytes(b"\xef\xbb\xbf" + MODEL_WITH_EMAIL.encode())
    (tmp_path / "cookie.py").write_bytes(
        b"# -*- coding: latin-1 -*-\n# \xe9\n" + MODEL_WITH_EMAIL.encode()
    )
    idx = build_index(tmp_path, V, {}, set(), [])
    assert idx.not_parsed == [] and len(idx.fields) == 2


@pytest.mark.parametrize(
    ("field", "category"),
    [
        ("aadhaar_id", "government_id"),
        ("voter_id", "government_id"),
        ("passport_id", "government_id"),
        ("upi_id", "financial"),
        ("email_id", "contact"),
        ("blood_count", "health"),
        ("health_status", "health"),
        ("phone_status", "contact"),
    ],
)
def test_unambiguous_names_survive_ambiguous_block_words(field, category):
    assert match_field("Category", field, V)[0] == category
