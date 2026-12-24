# trustbutaudit

**Find the security and privacy mistakes in your code before your users do.**

[![CI](https://github.com/sudheerprince/trustbutaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/sudheerprince/trustbutaudit/actions/workflows/ci.yml) [![PyPI](https://img.shields.io/pypi/v/trustbutaudit)](https://pypi.org/project/trustbutaudit/) [![Python versions](https://img.shields.io/pypi/pyversions/trustbutaudit)](https://pypi.org/project/trustbutaudit/) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/sudheerprince/trustbutaudit/blob/main/LICENSE)

**Status: early development (0.1.x). Core works, more checks coming.** Contributions are welcome: see [good first issues](https://github.com/sudheerprince/trustbutaudit/labels/good%20first%20issue). Questions and ideas go in [Discussions](https://github.com/sudheerprince/trustbutaudit/discussions).

## The problem

Most apps hold customer data, and more of them now send text to AI models like ChatGPT or Claude. Small mistakes slip in easily:

- An API key gets committed to the repo.
- A package with a known security hole stays in `requirements.txt`.
- A customer's phone number or email ends up in the logs.
- A new AI feature sends customer details to an outside AI company, and nobody decided that on purpose.

Each one is cheap to fix while you write the code, and expensive after release: a leaked key, a data breach, or hard questions under privacy laws like India's DPDP Act or Europe's GDPR.

## What it does

Run one command on your project:

```
pip install trustbutaudit
trustbutaudit tools install
trustbutaudit scan .
```

It checks for all four mistakes above and gives you one report, with the file, the line, and how to fix it:

```
HIGH      Personal data may reach an external AI model app.py:18  PD002
          Personal data reaches an external AI model. Is it needed, and is it covered by your notice, lawful basis and vendor contract?
          Path: app.py:20 reads Customer.phone
          Path: app.py:18 passed to client.chat.completions.create
          Fix: Send only what the model needs: mask or drop personal fields, or list your masking function in sanitizers.
```

## Who it is for

| You are | It helps you |
|---|---|
| A solo developer | Catch serious mistakes before launch |
| A small business without security staff | Get a short list of what to fix first |
| A larger company | Stop new issues in pull requests without fixing the whole backlog first |
| A team adding AI to a live system | See what personal data the new feature sends to a model |
| An agency or consultant | Give a client a repeatable first review |
| A student or new contributor | Learn from real findings, and add checks |

Each case is worked through in [docs/use-cases.md](https://github.com/sudheerprince/trustbutaudit/blob/main/docs/use-cases.md). Some of them need parts that are still planned.

## Why use it

- **One command, one report**, instead of setting up and reading four tools.
- **Works on existing projects:** record today's findings once, and after that only new problems fail your build.
- **Safe by design:** scanners are verified before they run, and reports never show your secrets.
- **Honest:** it flags points for a person to review. No "compliance score", and it is not legal advice.

Privacy checks currently work on Python apps that describe their data with Django models, Pydantic models, dataclasses, SQLAlchemy models or SQLModel models. If none are found, the report says so.

## What it checks today

Today it looks for:

- secrets left in code (Gitleaks)
- packages with known vulnerabilities, and risky Dockerfile and other configuration (Trivy)
- insecure Python code (Bandit)
- personal data reaching logs or print calls (check PD001) and AI model calls (check PD002), with its own built-in Python check

It runs these trusted open-source scanners, merges what they find, and gives one report.

Planned, not built yet:

- risky use of AI model output
- AI agents given dangerous tools without a human approval step
- untrusted content, such as web pages, emails or uploads, placed into prompts
- for each privacy finding, the parts of India's DPDP Act and the EU's GDPR that a person should review
- a GitHub Action, and SARIF and Markdown reports

## Install

You need Python 3.11 or later (tested on 3.11, 3.12 and 3.13), on Linux or macOS.

```
pipx install trustbutaudit      # or: pip install trustbutaudit
trustbutaudit tools install
trustbutaudit scan path/to/your/repo
```

## Try it on the samples

```
git clone https://github.com/sudheerprince/trustbutaudit.git
cd trustbutaudit
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
trustbutaudit tools install
trustbutaudit scan samples/vulnerable-shop
```

`tools install` downloads the pinned Gitleaks and Trivy from their GitHub releases into your user cache folder, and checks each download against the SHA-256 in `src/trustbutaudit/toolchain.lock` before it is unpacked or run. On the first scan, Trivy downloads its vulnerability database.

`samples/vulnerable-shop` is a small made-up Django shop with planted issues (listed in its `PLANTED.md`). `samples/clean-shop` is the same shop with every issue fixed. This is the report from a run on 20 December 2026 (the advisories change as Trivy's database is updated; progress lines, which go to stderr, are left out):

```
16 new issues.

CRITICAL  pyjwt: PyJWT: Authentication bypass via improper public key validation requirements.txt:1  CVE-2026-102268
          PyJWT 1.7.1 has a known problem (CVE-2026-102268): pyjwt: PyJWT: Authentication bypass via improper public key validation
          Fix: Upgrade PyJWT to 2.14.0 or later.
HIGH      Image user should not be 'root'          Dockerfile:1  DS-0002
          Specify at least 1 USER command in Dockerfile with non-root user as argument
          Fix: Add 'USER <non root user name>' line to the Dockerfile
HIGH      python-jwt: Key confusion through non-blocklisted public key formats requirements.txt:1  CVE-2022-29217
          PyJWT 1.7.1 has a known problem (CVE-2022-29217): python-jwt: Key confusion through non-blocklisted public key formats
          Fix: Upgrade PyJWT to 2.4.0 or later.
HIGH      pyjwt: pyjwt: Verification key substitution via unvalidated JWKS redirects requirements.txt:1  CVE-2026-102267
          PyJWT 1.7.1 has a known problem (CVE-2026-102267): pyjwt: pyjwt: Verification key substitution via unvalidated JWKS redirects
          Fix: Upgrade PyJWT to 2.14.0 or later.
HIGH      pyjwt: PyJWT accepts unknown `crit` header extensions (RFC 7515 §4.1.11 MUST violation) requirements.txt:1  CVE-2026-32597
          PyJWT 1.7.1 has a known problem (CVE-2026-32597): pyjwt: PyJWT accepts unknown `crit` header extensions (RFC 7515 §4.1.11 MUST violation)
          Fix: Upgrade PyJWT to 2.12.0 or later.
HIGH      python-pyjwt: PyJWT: Authentication bypass due to forged JSON Web Tokens requirements.txt:1  CVE-2026-48526
          PyJWT 1.7.1 has a known problem (CVE-2026-48526): python-pyjwt: PyJWT: Authentication bypass due to forged JSON Web Tokens
          Fix: Upgrade PyJWT to 2.13.0 or later.
HIGH      PyJWT: HS256/384/512 verify accepts empty HMAC key via oct JWK (PyJWK/PyJWKClient) enabling token forgery requirements.txt:1  GHSA-pxh4-856f-4h89
          PyJWT 1.7.1 has a known problem (GHSA-pxh4-856f-4h89): PyJWT: HS256/384/512 verify accepts empty HMAC key via oct JWK (PyJWK/PyJWKClient) enabling token forgery
          Fix: Upgrade PyJWT to 2.14.0 or later.
HIGH      subprocess call with shell=True identified, security issue. shop/invoices.py:8  BANDIT-B602
          subprocess call with shell=True identified, security issue. (BANDIT-B602, https://bandit.readthedocs.io/en/1.9.4/plugins/b602_subprocess_popen_with_shell_equals_true.html)
          Fix: Fix the flagged line or replace it with a safer call. See the Bandit link in the message.
HIGH      Detected a Generic API Key, potentially exposing access to various services and sensitive operations. shop/payments.py:7  SECRET
          Detected a Generic API Key, potentially exposing access to various services and sensitive operations. (rule generic-api-key)
          Fix: Remove it from the code, then replace (rotate) the secret: it is already exposed.
HIGH      Personal data may reach an external AI model shop/assistant.py:10  PD002
          Personal data reaches an external AI model. Is it needed, and is it covered by your notice, lawful basis and vendor contract?
          Path: shop/assistant.py:9 reads Customer.email
          Path: shop/assistant.py:9 assigned to prompt
          Path: shop/assistant.py:10 passed to client.chat.completions.create
          Fix: Send only what the model needs: mask or drop personal fields, or list your masking function in sanitizers.
HIGH      Personal data may reach a log or print call shop/views.py:16  PD001
          Personal data reaches a log or print call. Is it needed there, or can it be masked or replaced with an id?
          Path: shop/views.py:16 reads Customer.phone
          Path: shop/views.py:16 passed to logger.info
          Fix: Log an id instead, or mask the value with a function listed in sanitizers.
MEDIUM    pyjwt: PyJWT: Denial of Service via outbound request amplification on unknown key identifiers requirements.txt:1  CVE-2026-101917
          PyJWT 1.7.1 has a known problem (CVE-2026-101917): pyjwt: PyJWT: Denial of Service via outbound request amplification on unknown key identifiers
          Fix: Upgrade PyJWT to 2.14.0 or later.
MEDIUM    pyjwt: PyJWT: Token revocation bypass via non-canonical signature decoding requirements.txt:1  CVE-2026-102269
          PyJWT 1.7.1 has a known problem (CVE-2026-102269): pyjwt: PyJWT: Token revocation bypass via non-canonical signature decoding
          Fix: Upgrade PyJWT to 2.14.0 or later.
MEDIUM    pyjwt: pyjwt: Denial of Service via regular expression backtracking in is_pem_format requirements.txt:1  CVE-2026-102270
          PyJWT 1.7.1 has a known problem (CVE-2026-102270): pyjwt: pyjwt: Denial of Service via regular expression backtracking in is_pem_format
          Fix: Upgrade PyJWT to 2.14.0 or later.
LOW       No HEALTHCHECK defined                   Dockerfile:1  DS-0026
          Add HEALTHCHECK instruction in your Dockerfile
          Fix: Add HEALTHCHECK instruction in Dockerfile
LOW       Consider possible security implications associated with the subprocess module. shop/invoices.py:3  BANDIT-B404
          Consider possible security implications associated with the subprocess module. (BANDIT-B404, https://bandit.readthedocs.io/en/1.9.4/blacklists/blacklist_imports.html#b404-import-subprocess)
          Fix: Fix the flagged line or replace it with a safer call. See the Bandit link in the message.

Coverage
  Secrets: checked (gitleaks 8.30.1)
  Packages and configuration: checked (trivy 0.77.0)
  Python code: checked (bandit 1.9.4)
  Privacy and AI: checked (privacy 0.1.2)
  Python checks looked at 8 Python files.
  Vulnerability database is from today.

Flags points to review. Not legal advice and not proof of compliance.
```

The exit code was 1: there are new findings at `high` or above. Exit codes:

| Code | Meaning |
|---|---|
| 0 | Finished. Nothing new at or above `--fail-on` (default `high`) |
| 1 | New findings at or above `--fail-on` |
| 2 | Wrong usage or config |
| 3 | The scan is incomplete, for example a scanner is missing or failed. This wins over 0 and 1 |

Other commands:

- `trustbutaudit baseline create` accepts every current finding, so only new issues fail the build from then on. Commit `.trustbutaudit/baseline.json`.
- `trustbutaudit scan --format json` writes a JSON report.
- `trustbutaudit explain PD001` says what a check finds and how to fix it.
- `trustbutaudit doctor` says what is installed and what would not be checked.

## Principles

- **Your code stays with you.** No upload, no account, no telemetry. The network is used only to download the scanners and Trivy's vulnerability database.
- **Only new issues fail the build**, so a live system can start using it today.
- **Nothing is hidden.** If a check did not run, the report says so.
- **Measured, not claimed.** The precision of each check will be measured on projects it was not built on, and published.

## Limits

- It reads code. It does not test a running system.
- It gives no compliance score.
- In version 1, code, privacy and AI checks cover Python. Other languages get secret, dependency and configuration checks.
- The legal mapping has not been reviewed by a lawyer.
- The privacy checks do not follow personal data across functions. Data passed into a function and logged there is missed.
- Data that comes back unchanged from a helper function the check does not know is missed (`logger.info(tidy(customer.phone))` is not reported).
- The `sanitizers` setting changes results only for calls that would otherwise pass personal data on: methods called on personal data (such as `customer.phone.masked()`) and string builders (such as `format` or `join`). A call to any other function already counts as giving back no personal data.
- Opengrep is pinned in `toolchain.lock` but not run yet. The privacy checks use a built-in Python detector instead ([decision 0001](https://github.com/sudheerprince/trustbutaudit/blob/main/docs/decisions/0001-opengrep-taint.md)).
- The scanned repository's own scanner settings files (`.gitleaks.toml`, `.gitleaksignore`, `.bandit`, `trivy.yaml`, `.trivyignore`, `.trivyignore.yaml`) are ignored, so they cannot hide findings. The report lists the ones it found. Inline ignore comments (`# nosec`, `gitleaks:allow`) are honoured.
- Names the check does not know, such as `pan_id`, are not treated as personal data until you list them under `personal_data.add` in `.trustbutaudit/config.yml`.
- A field named like `blood_type` is not flagged, because `type` is a block word. List it under `personal_data.add` to have it checked.
- `TRIVY_*` environment variables set by whoever runs the scan are still obeyed.
- Two advisories for the same package in one lockfile, or the same misconfiguration twice in one file, share a fingerprint, so accepting one accepts both.
- The secret scan skips generated and installed folders (`__pycache__`, `.venv`, `venv`, `.tox`, `.nox`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `node_modules`, `.git`) and `.pyc` files, at any depth. A secret committed inside one of them is not reported. `tests/` is scanned.
- Isolation from a repository's own scanner settings is tested on Linux and macOS only.
- Bandit findings are told apart by their order inside a function, not by the line's text, so a secret on the line never reaches the baseline. Adding an earlier finding of the same check to that function can make a later accepted one show as new.

## Notice

This tool flags risks for a person to review. **It is not legal advice, and it does not certify compliance** with the DPDP Act, the GDPR or any other law. Every report ends with: "Flags points to review. Not legal advice and not proof of compliance."

## Documents

- [Is your AI feature sending customer data to the model?](https://dev.to/sudheerprince/is-your-ai-feature-sending-customer-data-to-the-model-check-it-before-you-ship-5963): an article on why this tool exists, with a worked example (DEV.to)
- [Use cases](https://github.com/sudheerprince/trustbutaudit/blob/main/docs/use-cases.md)
- [Design](https://github.com/sudheerprince/trustbutaudit/blob/main/docs/design.md), including lessons from earlier projects
- [Third-party scanners and their licences](https://github.com/sudheerprince/trustbutaudit/blob/main/THIRD_PARTY.md)
- [Contributing](https://github.com/sudheerprince/trustbutaudit/blob/main/CONTRIBUTING.md)
- [Changelog](https://github.com/sudheerprince/trustbutaudit/blob/main/CHANGELOG.md)
- [Discussions](https://github.com/sudheerprince/trustbutaudit/discussions): questions, ideas and what you found

## How this was built

Built with AI assistance; every change was reviewed and tested.

## Licence

[Apache-2.0](https://github.com/sudheerprince/trustbutaudit/blob/main/LICENSE). This includes the rule and legal mapping files we write.

Contributions need a sign-off under the [Developer Certificate of Origin](https://developercertificate.org/): use `git commit -s`. See [CONTRIBUTING.md](https://github.com/sudheerprince/trustbutaudit/blob/main/CONTRIBUTING.md).

The scanners the tool runs (Gitleaks, Trivy, Bandit) and the pinned Opengrep are separate programs under their own licences. See [THIRD_PARTY.md](https://github.com/sudheerprince/trustbutaudit/blob/main/THIRD_PARTY.md).
