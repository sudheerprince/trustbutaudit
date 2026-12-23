# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/); before 1.0, a minor version may change the baseline or config format.

## Unreleased

- Privacy checks also learn personal fields from SQLAlchemy models (`__tablename__`, `Column(...)`, `mapped_column(...)`, `Mapped[...]`) and SQLModel table models, not just Django, Pydantic and dataclasses.
- The note shown when no models are found now names SQLAlchemy and SQLModel too, and a bare SQLAlchemy declarative base is no longer counted as a model class.

## 0.1.2 (2026-12-20)

- The report says when the privacy checks had nothing to follow: no Django, Pydantic or dataclass models were found, or the models found hold no personal data fields.
- Tested on Python 3.12 as well as 3.11 and 3.13 (thanks @dantebo3010).

## 0.1.1 (2026-12-20)

- Clearer project description and README opening: the problem it solves, who it is for, and why to use it.
- README states that privacy checks learn personal fields from Django models, Pydantic models and dataclasses.

## 0.1.0 (2026-12-20)

First release.

- `trustbutaudit scan`: runs Gitleaks 8.30.1, Trivy 0.77.0 and Bandit 1.9.4, each pinned and checked by SHA-256, plus built-in privacy checks.
- PD001: personal data reaching logs or print. PD002: personal data reaching an external AI model call (OpenAI, Anthropic, LiteLLM, LangChain).
- Baseline (`.trustbutaudit/baseline.json`) so only new findings fail a build. Exit codes 0, 1, 2, 3 (incomplete scan).
- Terminal and JSON reports; `.trustbutaudit/config.yml`; `tools`, `explain`, `doctor` commands.
- A scanned repository's own scanner settings files are ignored, so they cannot hide findings.
- Fingerprints never contain a secret or the text of a flagged line.
- The secret scan skips generated and installed folders (`__pycache__`, `.venv`, `node_modules` and similar) but still covers `tests/`.
- `trustbutaudit --version`.
