# Design: a local-first code audit tool for security, privacy and AI use

Status: approved by the owner on 20 December 2026. Name: **`trustbutaudit`**. Use cases: [use-cases.md](use-cases.md).

Contents: 1 Intent · 2 Goals · 3 Languages · 4 Constraints · 5 Approaches · 6 Lessons from earlier projects · 7 Licences and scanners · 8 Architecture · 9 Findings · 10 Checks · 11 Legal mapping · 12 Baseline · 13 Commands · 14 Installing scanners · 15 GitHub Action · 16 Testing · 17 Contributors · 18 Milestones · 19 Risks · 20 Verified facts · 21 Calls to check · 22 Name

## 1. Intent and why

Teams ship code that leaks secrets, uses vulnerable packages, writes personal data to logs or sends it to AI models. They often find out after release. Good scanners exist, but a small team has to choose, install and read several of them, and then work out which findings touch data protection duties.

`trustbutaudit` runs trusted scanners and its own privacy and AI checks, then gives one short report: what is wrong, where, how to fix it, and which DPDP or GDPR point a person should review. It runs on a laptop and on each pull request.

Why now: most DPDP duties for businesses start on 13 May 2027.

Similar tools exist. We learn from them (section 6) and use them where we can. The project does not depend on being the first.

It is also a portfolio project for a GenAI Tech Lead role, so the owner must be able to explain each decision here.

## 2. Goals, non-goals, anti-goals

**Goals**
1. One command produces one merged and prioritised report for a repository in any language.
2. A live system can adopt it without fixing its whole backlog: only new issues fail the build.
3. Twelve privacy and AI checks of our own, for Python first, with measured precision.
4. Legal mappings and rules are plain files that contributors can edit.
5. Code stays on the machine where the tool runs.

**Non-goals for version 1**
- Testing a running system, or attacking prompts
- A web dashboard, accounts or hosting
- Automatic code fixes
- Own code checks for languages other than Python
- Duties that code cannot show: contracts, notices, breach reporting, grievance handling

**Anti-goals: the project has failed if**
- it says or implies that a system "is compliant", or prints a compliance score
- it prints or stores a secret or a real personal data value
- it hides that a check did not run
- developers switch it off because of noise

## 3. What "any language" means

This must be clear in the README, because it is easy to oversell.

| Area | Coverage in version 1 |
|---|---|
| Secrets | Any text file |
| Vulnerable dependencies | Lockfiles that Trivy supports |
| Configuration mistakes | Files that Trivy supports, such as Dockerfiles and Terraform |
| Insecure code | Python |
| Privacy and AI checks | Python |

Each report ends with a coverage section that names what was not checked.

## 4. Constraints

- **Static only.** It never imports or runs the scanned code.
- **Local.** No code, finding or telemetry is uploaded. The network is used only to download scanners and Trivy's vulnerability database.
- **Python 3.11+**, Linux and macOS first. Windows is best effort in version 1.
- **Licence:** Apache-2.0, including rule and mapping files (section 7).
- **Written from scratch**, with made-up samples. No employer code, files or data.
- **The scanned repository is untrusted.** It cannot make the tool run code (section 13).

## 5. Approaches considered

| Approach | For | Against |
|---|---|---|
| Python library | Simple to publish | Only helps Python projects that call it |
| **Command line tool + GitHub Action** | Any repo, locally and in CI; nothing to host | Users need scanners installed (we automate this) |
| Editor extension | Fast feedback | One editor at a time; still needs the engine below it |
| Hosted service | Easy for non-developers | Hosting cost, and customers must upload code |

**Picked by the owner: the command line tool with a GitHub Action.** The others can be built later on the same JSON output.

## 6. Lessons from earlier projects

Based on their READMEs, licences, activity and public issues, read on 20 December 2026. We did not run these tools. Some limits below are the authors' own honest statements. We take ideas, not code.

### Projects that trace personal data in code

**[PIIFlow](https://github.com/Karansingh1999/PIIFlow)** (Apache-2.0, 58 stars)
- *Does well:* traces personal data from a web request to an AI call and shows the path. It separates "data flows here" from "this breaks your policy". A partly failed scan has its own exit code (3). Its README states its limits clearly.
- *Limits:* sources are request data; its README lists "framework-generated values", closures and generators among known misses. Benchmarks are synthetic, and the authors say not to read them as real-world proof. Its GitHub repository was created and last pushed on the same day, 20 August 2026, and the README says it is not claimed to be on PyPI.
- *We differ:* start from Django models, measure on real projects, and publish to PyPI.

**[Bearer](https://github.com/Bearer/bearer)** (Elastic License 2.0, 2.8k stars, active)
- *Does well:* a mature scanner that ranks findings by sensitive data, recognises 120+ data types, makes a privacy report, and can report only new findings on a branch.
- *Limits:* the licence does not allow offering it as a hosted service. Its README places tracking across files in the paid Pro version. Users report false alarms: in [#1883](https://github.com/Bearer/bearer/issues/1883), a secret rule matches "des" inside "Description". In [#1857](https://github.com/Bearer/bearer/issues/1857), scans failed while loading remote rules.
- *We differ:* match whole words in names; ship rules inside the release; keep everything under an open licence.

**[Privado](https://github.com/Privado-Inc/privado)** (LGPL-3.0, 669 stars, active)
- *Does well:* maps 110+ personal data elements to third parties, databases and logs, and helps build records of processing.
- *Limits:* the README lists Java and Python, and points to its cloud dashboard, with a free account, for viewing results and reports. A user found that the local summary had gone ([#60](https://github.com/Privado-Inc/privado/issues/60)). Another reported a scan of about 70,000 lines still running after 24 hours with little feedback ([#87](https://github.com/Privado-Inc/privado/issues/87), closed after a performance change).
- *We differ:* the full report is local and needs no account; each scanner has a time limit and shows progress.

### Projects about AI systems

**[SafeAI](https://github.com/ikaruscareer/SafeAI)** (Apache-2.0, 33 stars, active)
- *Does well:* reports what an AI agent can *newly* do compared with an approved baseline. "Unknown" is never treated as safe. No scores.
- *Limits for our purpose:* it is about what agents are allowed to do. Its README does not mention GDPR or DPDP.
- *We differ:* our subject is personal data and general security. We share its ideas on baselines and on "unknown".

**[EU AI Act Scanner](https://github.com/Peaky8linders/eu-ai-act-scanner)** (Apache-2.0, 7 stars, active)
- *Does well:* local, evidence with file and line, can read results from Semgrep, Bandit and others, and first decides whether a project is in scope. Confirmed false alarms become benchmark cases.
- *Limits:* it prints an "overall compliance score" in percent. Its README explains that scores are not verdicts, but a percentage is easy to quote without that note.
- *We differ:* no score at all. We adopt its habit of turning each confirmed false alarm into a test.

**[promptfoo](https://github.com/promptfoo/promptfoo)** (MIT, 28.6k stars, now part of OpenAI) and **[garak](https://github.com/NVIDIA/garak)** (Apache-2.0, 10.5k stars)
- *Do well:* test AI apps and models by sending them real prompts and attacks. Large communities and many plugins. promptfoo also offers review of pull requests for AI-related security.
- *Limits for our purpose:* testing needs a model or app to call, which often means an API key. Judging the answers is hard: garak's open issues include a judge's unreadable answer counted as a successful attack ([#2136](https://github.com/NVIDIA/garak/issues/2136)), and accuracy figures questioned against 390 hand-labelled replies ([#2578](https://github.com/NVIDIA/garak/issues/2578)).
- *We differ:* we check code before release, and recommend these tools for testing afterwards.

### Small DPDP projects

**[Vettam DPDP Compliance Scanner](https://github.com/Vettam/dpdp-compliance-scanner)** (Apache-2.0, 5 stars, last pushed October 2026)
- *Does well:* the most careful legal work we found. It keeps the Gazette texts in the repository, marks each rule as `settled`, `arguable` or `open`, gives the date each duty starts, and separates "your code changed" from "our rules changed". It scans websites as well as code.
- *Limits for our purpose:* its README describes finding columns, form fields, dependencies and calls to known vendors. It does not describe following a field's value into a log line or a prompt. DPDP only; no secret or vulnerability scanning.
- *We differ:* follow values through code, add security scanning, and cover GDPR. **A team that needs a DPDP data map or notice help should use Vettam's tool, and our README should say so.**

**[DPDP Compliance Engine](https://github.com/abhinavsricharan/dpdp-compliance-engine)** (no licence found, 0 stars)
- *Good idea:* static analysis first, then a language model of the user's choice to judge the results.
- *Limits:* the README says this repository is the marketing and demonstration website, so we could not check how the engine works. With no licence, nothing may be reused.

### What we changed because of these

| Lesson | From | Change in this design |
|---|---|---|
| Partial words cause false alarms | Bearer | Names are split into words and matched whole (section 8) |
| Downloading rules at scan time breaks scans | Bearer | Rules ship with the release (section 7) |
| Law is not equally clear everywhere | Vettam | `certainty` and `applies_from` on each legal point (section 11) |
| A tool upgrade should not break a team's build | Vettam | Findings from new or changed checks warn first (section 12) |
| "Could not tell" is neither safe nor guilty | SafeAI, garak | Separate "not checked" state and exit code 3 (sections 8, 13) |
| People need progress and time limits | Privado | Progress line and timeout per scanner (section 8) |
| Results must be usable without an account | Privado | Complete local reports |
| Scores get misread | EU AI Act Scanner | No score, as an anti-goal and a test |
| Synthetic benchmarks prove little | PIIFlow, garak | Hand-labelled findings from real projects (section 16) |
| False alarms are useful | EU AI Act Scanner | Each confirmed one becomes a `good/` sample (section 16) |

## 7. Licences and scanners

### Our licence: Apache-2.0

Decided by the owner. It covers the code, our rule files and our legal mapping files.

| Licence | Why it was or wasn't picked |
|---|---|
| **Apache-2.0** | **Picked.** Companies can adopt it easily, and contributors grant a patent licence for what they contribute |
| MIT | Just as easy and shorter, but has no explicit patent grant |
| GPL-3.0 | Would keep distributed changes open, but some companies avoid it, and plugin authors would have to think about its terms |
| AGPL-3.0 | Would also cover hosted versions, but is the one companies avoid most often. Adoption matters more to us |

**The trade-off:** anyone may build a closed or paid product from this code, as long as they keep the notices. We accept that in return for wider use.

Contributions need a DCO sign-off (section 17). There is no separate contributor agreement.

### Scanners

| Part | Tool | Licence | Use |
|---|---|---|---|
| Secrets | Gitleaks 8.30.1 | MIT | Separate program |
| Dependencies, configuration | Trivy 0.77.0 | Apache-2.0 | Separate program |
| Code rule engine | Opengrep 2.2.0 | LGPL-2.1 | Separate program |
| General Python security | Bandit | Apache-2.0 | Python dependency, run as a separate process |

Versions of the first three are the latest on 20 December 2026.

**Each scanner stays a separate program under its own licence.** We start it as its own process and read its output. We do not copy its code into ours, link to it or change it. Gitleaks, Trivy and Opengrep are downloaded to the user's machine from their own releases, not bundled in our package. `THIRD_PARTY.md` will list each one with its licence and source link. If we ever bundle them, for example in a Docker image, we must first meet each licence's distribution terms, including LGPL-2.1 for Opengrep.

**We cannot use Semgrep's public rules.** The [Semgrep Rules License](https://semgrep.dev/legal/rules-license) says: "You may use the rules only for your own internal business purposes", and does not allow distributing them or offering them as a service. The archived `opengrep-rules` copy carries the Commons Clause, which bars selling. `trailofbits/semgrep-rules` is AGPL-3.0. None suits a tool that agencies and businesses may use and build on.

So:
- The engine is **Opengrep**. It reads the same rule format, and its README lists cross-function and cross-file tracking and signed releases.
- **We ship only rules we write.** Contributors confirm that a rule is their own work.
- **Bandit** covers general Python security.
- Users may add a folder of rules they have the right to use, with `--rules DIR`. We never download third-party rules for them.

**Gitleaks is finished software.** Its README says it is feature complete and will get security patches only; the author now works on Betterleaks (MIT). We start with Gitleaks behind an adapter, so it can be replaced.

## 8. Architecture

```
                trustbutaudit scan .
                      |
            config + file discovery
                      |
    +---------+-------+-------+-----------+
    |         |               |           |
 Gitleaks   Trivy          Bandit     personal data index
    |         |               |           |
    |         |               |      Opengrep + our rules
    +---------+--- adapters --+-----------+
                      |
              Finding (one shape)
                      |
    redact -> merge -> map to law -> baseline -> rank
                      |
         terminal / JSON / SARIF / Markdown
```

| Module | Job | Must not |
|---|---|---|
| `toolchain` | Find, download and verify scanners | Run a file whose checksum differs |
| `adapters/*` | Run one scanner and turn its output into findings | Print, or decide what fails |
| `rules/` | Our Opengrep rule files | Contain third-party rules |
| `detectors/` | Checks that rule files cannot express | Import scanned code |
| `pipeline` | Redact, merge, map, baseline, rank | Know about a particular scanner |
| `mappings/` | Legal review points as YAML | Contain code |
| `reporters/*` | Write one output format | Change findings |

Scanners run at the same time. Each shows a progress line and has a time limit (default 10 minutes). A crash, timeout or unreadable output is a **scanner error**, shown as "not checked". It is never counted as "no findings". Files that cannot be parsed are listed the same way.

**Rules or detectors?** Use an Opengrep rule whenever it can express the check, because adding a language is then a new rule file. Use a Python detector only when knowledge from several files must be joined.

### The personal data index

Most of our checks need to know which values are personal data. The index reads Python files with the standard `ast` module and collects:

1. fields of Django models, Pydantic models, dataclasses, SQLAlchemy models and SQLModel models whose names match `data/personal_data.yml`
2. fields the user lists in the config

**Matching is by whole words.** `phoneNumber` and `phone_number` become `phone`, `number`. `email` matches `customer_email` but not `emailer`. A name with a blocking word, such as `email_template` or `phone_model`, does not match.

Each name has a category (`contact`, `identity`, `government_id`, `financial`, `health`, `location`, `child`) and a confidence. `aadhaar_number` is high. `name` is low, and counts only on a class that looks like a person (`User`, `Customer`, `Patient`, `Employee`, `Student`).

The index then generates Opengrep rules in a temporary folder, with these fields as sources. Data tracking stays in one engine, and we do not write our own.

**First technical risk:** do generated rules give useful results at acceptable speed on a real Django project? Weekend 1 answers this before other work depends on it. If they do not, the fallback is tracking inside one function with a Python detector, and the README says so.

## 9. Finding data model

```json
{
  "schema_version": 1,
  "id": "PD001",
  "check_version": 1,
  "fingerprint": "v1:9f2c...",
  "title": "Phone number written to application log",
  "category": "privacy",
  "severity": "high",
  "confidence": "medium",
  "location": {"path": "support/views.py", "line": 58, "end_line": 58},
  "trace": [{"path": "support/views.py", "line": 51, "note": "Customer.phone"}],
  "data_categories": ["contact"],
  "message": "Customer.phone reaches logger.info().",
  "fix": "Log the customer id, or mask the number.",
  "sources": ["opengrep:PD001"],
  "review_points": ["dpdp.s8_5", "gdpr.art32"],
  "status": "new"
}
```

- `category`: `secret`, `dependency`, `misconfig`, `code`, `privacy`, `ai`
- `severity`: `critical`, `high`, `medium`, `low`. Each adapter has a table that translates its scanner's levels.
- `confidence`: `high`, `medium`, `low`
- `status`: `new`, `new_check`, `accepted`, `expired` (section 12)
- Dependency findings also carry `package`, `installed_version`, `fixed_version` and `advisory`.

**Redaction** happens in the adapter. A secret value never enters a finding; only its type and place do. Reports contain no code snippets in version 1, because code can hold personal data. Field names and paths do appear.

### Fingerprints

Line numbers change too often, so they are not used.

| Kind | SHA-256 of |
|---|---|
| Code, privacy, AI | check id, path, enclosing function, code line without spaces, occurrence number |
| Bandit | check id, path, enclosing function, occurrence number. **No line text**: a comment or string on the line can hold a password |
| Secret | check id, path, occurrence number. **Never the secret**: a hash of a weak secret can be guessed |
| Dependency | advisory id, package, lockfile path |
| Configuration | check id, path, resource name |

Two known effects. Moving a file makes its findings new, and `baseline update` handles that. Replacing an accepted secret with another one of the same type in the same file is not noticed, which is one more reason to fix secrets rather than accept them.

### Merging and order

- Same fingerprint: one finding.
- Same category, path and line from two tools: merged, keeping both `sources` and the higher severity and confidence.
- Password found by both Bandit and Gitleaks: the `secret` finding wins.
- Same advisory in several lockfiles: separate findings, shown as one group.
- Trivy's own secret scan stays off, so secrets have one source.

Order: new before accepted, then severity, confidence and path. Low-confidence findings are counted but hidden unless `--all` is used, and never fail a build.

## 10. The first checks

All are for Python, and each ships with bad and good samples.

AI005 and AI006 were added by the owner on 20 December 2026, so that the tool audits AI systems as well as the data they receive. AI005 starts with the tool APIs of LangChain, LangGraph, the OpenAI Agents SDK, the Anthropic SDK and MCP servers written in Python. AI006 asks a question rather than accusing: separating data from instructions reduces prompt injection risk but does not remove it.

| Id | Detects | Likely false positives | Severity / confidence |
|---|---|---|---|
| **PD001** | Personal data reaching `logging`, `print` or `structlog` | Values already masked; misleading field names | High / medium |
| **PD002** | Personal data reaching an AI model call (OpenAI, Anthropic, LiteLLM, LangChain to start) | Local models; masking we do not recognise; agreed use | High / medium |
| **PD003** | Personal data reaching another outside service: `requests`, `httpx`, common analytics clients | Internal services; a payment or email vendor that needs it | Medium / medium. High for `health`, `financial`, `government_id` |
| **PD004** | Django REST Framework serializer with `fields = "__all__"` on a model with personal data | Admin-only endpoints | High / high |
| **PD005** | Personal data in a URL or query string | Internal links; hashed values | Medium / medium |
| **PD006** | Government id, financial or health field in a plain text model field | Encryption in the database or disk; reference numbers | Medium / low |
| **AI001** | Request data joined into a *system* prompt | Trusted admin input; a fixed list of values | High / medium |
| **AI002** | Model output reaching `eval`, `exec`, a shell or raw SQL | Sandboxed execution | Critical / high |
| **AI003** | Model output marked as safe HTML (`mark_safe`, `Markup`) | Output cleaned by a sanitiser we do not know | High / high |
| **AI004** | Whole prompts or responses written to logs | Test or evaluation code | Medium / medium |
| **AI005** | An AI agent given a dangerous tool (shell, code execution, file deletion, payments, sending email, writing to a database) with no human approval step | Tools that are sandboxed or read-only; approval done outside the code we can see | High / medium |
| **AI006** | Untrusted content (fetched web pages, email bodies, uploaded files, database text written by users, tool results) placed into a prompt without being marked or separated as data | Content from trusted internal sources; prompts that already wrap it in clear delimiters | Medium / low at first, until measured |

These confidence levels are starting guesses. Measurement replaces them (section 16).

For the builder:
- Our checks skip `tests/`, `migrations/` and virtual environments by default. The secret scan does not skip tests.
- The secret scan skips only generated and installed folders, matched as a whole path segment at any depth: `__pycache__`, `.venv`, `venv`, `.tox`, `.nox`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `node_modules`, `.git`, plus `*.pyc` files. It is a Gitleaks path allowlist in the generated `gitleaks.toml`, anchored on the scan root; the user `exclude` setting is still not applied to it.
- Masking functions are listed in the config as `sanitizers`. Passing through one stops the flow.
- **PD002 and PD003 ask a question; they do not accuse.** For example: "Personal data reaches an external AI model. Is it needed, and is it covered by your notice, lawful basis and vendor contract?"

## 11. Legal mapping files

One YAML file per law, under `mappings/`. Checks refer only to keys.

```yaml
# mappings/dpdp.yml
law: "Digital Personal Data Protection Act, 2023 (India)"
source_url: "<official text>"
checked_on: 2026-12-20
reviewed_by: null          # set only after review by a qualified person
points:
  s8_5:
    ref: "Section 8(5)"
    summary: "Protect personal data with reasonable security safeguards."
    ask: "Who can read these logs, and how long are they kept?"
    checks: [PD001, PD004, PD005, PD006, AI002, AI003, AI004, AI005]
    applies_from: 2027-05-13
    certainty: arguable    # settled | arguable | open
    verified: true         # section number and meaning checked against the official text
```

- `summary` is in our own plain words. `ask` is a question a person can answer.
- `certainty` says how clear it is that this point applies to what the check found. `arguable` is the default. `settled` needs a qualified reviewer.
- A point not yet in force is still shown, with its date.
- A test rejects wording such as "violates" and "compliant".
- `verified: false` shows as "unconfirmed" in the report.
- While `reviewed_by` is empty, the report says the mapping has had no legal review.

**Starting set**

| Point | Meaning | Checks |
|---|---|---|
| DPDP s.5 | Notice: which data, for which purpose | PD002, PD003 |
| DPDP s.6(1) | Consent covers only data necessary for the purpose | PD002, PD003 |
| DPDP s.8(2) | A processor may be used only under a valid contract | PD002, PD003 |
| DPDP s.8(5) | Reasonable security safeguards | PD001, PD004, PD005, PD006, AI002, AI003, AI004, AI005, AI006, secrets |
| DPDP s.8(7) | Erase when the purpose is over, including at the processor | PD002, AI004 |
| DPDP s.9 | Children's data needs verifiable parental consent | Any finding with category `child` |
| DPDP s.16 | Government may restrict transfers to named countries | PD002, PD003 |
| GDPR Art. 5 | Principles of processing | PD001, PD002, PD004 |
| GDPR Art. 6 | Lawfulness of processing | PD002, PD003 |
| GDPR Art. 9 | Special categories of data | Any finding with category `health` |
| GDPR Art. 25 | Data protection by design and by default | PD004, PD006 |
| GDPR Art. 28 | Processor | PD002, PD003 |
| GDPR Art. 32 | Security of processing | PD001, PD005, PD006, AI002, AI003, AI004, AI005, AI006, secrets |
| GDPR Art. 44 | General principle for transfers | PD002, PD003 |

Dependency and configuration findings link to the security points only when severity is high or critical. Otherwise every line of the report repeats the same law.

## 12. Baseline: only new issues fail

`trustbutaudit baseline create` writes `.trustbutaudit/baseline.json`, which is committed:

```json
{"version": 1,
 "checks": {"PD002": 1, "AI003": 1},
 "entries": [
  {"fingerprint": "v1:9f2c...", "id": "PD002", "path": "support/ai.py",
   "reason": "existing", "accepted_by": null, "expires": null}
]}
```

`checks` records the version of every check that ran.

| Situation | Status | Can it fail the build? |
|---|---|---|
| In the baseline | `accepted` | No |
| Not in the baseline | `new` | Yes |
| Not in the baseline, and the check is newer than the version recorded there | `new_check` | No, a warning until `baseline update` |
| Entry is past its `expires` date | `expired` | Yes |
| Entry matches nothing any more | Listed as fixed | No |
| The scanner failed | Entries are kept, not treated as fixed | Exit code 3 |

Without a baseline, every finding is `new`.

`new_check` lets a team upgrade the tool without a surprise red build. The warning shows how many findings are waiting, so it cannot be missed.

**Accepting one finding:** `trustbutaudit baseline accept FINGERPRINT --reason "..." [--expires DATE]`. A reason is required. A unique short prefix of the fingerprint works.

**A pull request could hide an issue by adding it to the baseline.** We cannot fully prevent that, so we make it visible: the report begins with "This change accepts 2 new findings" and their reasons. The docs recommend a CODEOWNERS entry for the file.

**New advisories on old packages.** A vulnerability published yesterday should not block an unrelated change. With `--base REF`, a new dependency finding fails only if its lockfile changed since `REF`; otherwise it is a warning. Scheduled scans run without `--base`, so they do fail. If the base commit is missing, as in a shallow clone, the tool says so and uses the strict behaviour.

**Secrets:** `baseline create` warns that accepted secrets are still exposed and must be replaced.

## 13. Command line, config and exit codes

```
trustbutaudit scan [PATH]        --format terminal|json|sarif|markdown  --output FILE
                             --base REF  --fail-on critical|high|medium|low|none
                             --only secrets,deps,misconfig,code,privacy,ai
                             --all  --offline  --rules DIR  --system-tools
trustbutaudit baseline create|update|accept
trustbutaudit tools install|list|verify
trustbutaudit explain PD002      what it finds, how to fix it, review points
trustbutaudit doctor             what is installed, and what would not be checked
```

| Exit code | Meaning |
|---|---|
| 0 | Finished; nothing new at or above `--fail-on` (default `high`) |
| 1 | Finished; new findings at or above the limit |
| 2 | Wrong usage or config |
| 3 | Incomplete: a required scanner is missing or failed. Wins over 0 and 1; findings are still shown |

`.trustbutaudit/config.yml` is optional:

```yaml
fail_on: high
exclude: ["vendor/**"]
required_scanners: [gitleaks, trivy, bandit, opengrep]
sanitizers: [mask_phone]
personal_data:
  add: {Customer.loyalty_ref: contact}
  ignore: [Product.email_template]
laws: [dpdp, gdpr]
```

A command line option wins over the config file. An unknown key is an error, so a typo cannot quietly switch something off. With `--only`, only the scanners for those areas are required.

**Protection from an untrusted repository**
- Plugins load only from packages installed beside the tool, never from the scanned repo.
- Scanners are started with argument lists, never through a shell.
- A repo's own scanner settings (`.gitleaks.toml`, `trivy.yaml`, ignore comments) can hide findings. The report says when such files are present. Whether they can be switched off depends on each scanner's options, which still need checking.
- Links that lead outside the repository are not followed.
- Control characters are removed from paths and messages before printing.

## 14. Installing and pinning scanners

In March 2026 attackers [changed 75 of 76 version tags](https://snyk.io/articles/trivy-github-actions-supply-chain-compromise/) of Trivy's GitHub Action to malicious code. [Trivy's advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) covers the wider incident, which also reached the Trivy program itself. An audit tool must not become the way in. So:

1. `toolchain.lock` ships with our release and holds the exact version, download address and SHA-256 for each scanner and platform.
2. `trustbutaudit tools install` downloads to a user cache folder and checks the SHA-256 before unpacking or running. A mismatch stops with exit code 3.
3. Scanners never update themselves. A version change is a reviewed pull request, at least 7 days after the upstream release, except for urgent security fixes.
4. When changing the lock file, the maintainer also verifies the upstream signature where there is one. Opengrep and Trivy publish them.
5. A scanner already on the user's PATH is used only with `--system-tools`, and the report shows its version.
6. Bandit is pinned as a normal dependency.

| When a scanner is missing | Behaviour |
|---|---|
| On a laptop | Offers to install it |
| In CI | Exit code 3 with the install command. The Action installs first |
| Removed from `required_scanners` | Scan continues; the report says which area was not checked |
| `--offline` without a vulnerability database | Dependencies are "not checked"; exit code 3 if required |
| `--offline` with an old database | Scan runs, and the report shows the database age |
| No build for the platform | Clear message naming the platform |

## 15. GitHub Action

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full commit SHA>
        with: {fetch-depth: 0}
      - uses: <owner>/trustbutaudit@<full commit SHA>
```

- A thin wrapper: install the tool and scanners, scan with the base branch, write the Markdown report to the job summary.
- It needs read access only and no secrets, so it also works for pull requests from forks.
- SARIF upload is optional, because it needs the `security-events: write` permission.
- The docs tell users to pin by commit SHA and not to use `pull_request_target`. Our own workflows pin every action by SHA.

## 16. Testing and measured precision

| Level | What |
|---|---|
| Check tests | `bad/` and `good/` samples for every check, with lines marked `# expect: PD001` |
| Adapter tests | Saved scanner output, including empty, cut-off and changed formats |
| Pipeline tests | Merging, fingerprints after inserting lines, every row of the baseline table, redaction |
| End to end | `samples/vulnerable-shop` (small Django app with planted issues) and `samples/clean-shop` (same app, fixed) with real scanners |
| Safety tests | A planted fake secret appears in no output; hostile file names; a scanner with the wrong checksum is refused; no score or "compliant" in any report |

**Passing samples is not precision.** We write the samples, so they only show that nothing has broken. Precision is measured separately:

1. Choose at least 5 public, openly licensed Python projects that were not used while writing the rules. Record the exact commits.
2. Run our twelve checks. Label up to 50 random findings per check as *useful*, *right but not useful* or *wrong*, with a one-line reason. Labels are given without seeing the tool's confidence.
3. Publish, per check: findings, number labelled, precision. Small counts are stated plainly.
4. Keep the labels in the repo, so anyone can dispute them.
5. Each confirmed wrong finding becomes a `good/` sample. After rules change because of a project, that project no longer counts as unseen, and a new one takes its place.

| Share of findings that are right | Confidence |
|---|---|
| 80% or more | May be `high` |
| 50–79% | At most `medium` |
| Under 50% | `low`: hidden by default, cannot fail a build |
| Fewer than 10 labelled | At most `medium`, published as "not enough data" |

The 80% and 50% limits are our choice. We do not know how many real issues are missed, and the README says so. We publish only how many *planted* issues are found.

If labelling turns up what looks like a real vulnerability in someone's project, we tell its maintainers privately and do not publish it by name.

**Speed target:** under 2 minutes for a 100,000-line Python repo on a normal laptop once scanners are installed. Measured in weekend 1.

## 17. Contributor model

| Contribution | Needs | Good for |
|---|---|---|
| Personal data names, including Indian ids and languages | One line of YAML and a test | Beginners |
| A sample for a false alarm | A short Python file | Beginners |
| Labelling findings | Reading code | Reviewers |
| Legal mapping entry | YAML with an official link | Legal and privacy people |
| New rule, or a rule for another language | Rule file with bad and good samples | People who know the language |
| New scanner adapter | Python class and saved outputs | Experienced Python developers |

- `trustbutaudit dev new-check` creates the files for a check.
- Plugins are Python packages registered through entry points: `trustbutaudit.adapters`, `trustbutaudit.detectors`, `trustbutaudit.reporters`. Rule packs are packages with only YAML.
- **DCO:** every commit carries a `Signed-off-by` line (`git commit -s`), by which the author confirms the [Developer Certificate of Origin](https://developercertificate.org/): they have the right to submit the work under Apache-2.0. CI checks for it.
- Each pull request says whether AI helped. No rules copied from Semgrep's registry, and no code copied from the projects in section 6.
- A mapping change needs an official link, and a second person sets `verified: true`.
- The repo opens with about 10 starter issues, a code of conduct and a `SECURITY.md`.

## 18. Milestones

About seven weekends of the owner's time, including reading and understanding the code.

| Weekend | Result | Done when |
|---|---|---|
| 1 | **Risk test:** personal data index, PD001 and PD002 through Opengrep on a public Django project; speed measured | We know whether section 8 works, or use the fallback |
| 2 | Findings, pipeline, terminal and JSON reports, pinned installer, Gitleaks adapter | One command finds planted secrets, PD001 and PD002 |
| 3 | Trivy and Bandit adapters, merging, baseline, exit codes | `vulnerable-shop` gives one clean report; after a baseline the next run exits 0 |
| 4–5 | The other ten checks, including AI005 and AI006 | All samples pass |
| 6 | Mappings, SARIF and Markdown, GitHub Action | A test pull request fails on a new issue only |
| 7 | Precision measurement, README with a 30-second demo, contributor guide, release 0.1 | Someone new can install and run it from the README |

If time runs short, cut PD005, PD006 and AI004 first. Keep AI005 and AI006: they are what makes this an AI system audit. Do not cut the baseline, redaction or the precision table.

**Later, in likely order:** TypeScript rules, pre-commit hook, editor extension, optional AI triage.

AI triage would let a model suggest whether a finding is real. It would be off by default, work with a local model, warn before sending any code out, never hide a finding, and treat an unreadable answer as "no opinion". It would be scored against the labels from section 16. That comparison is a good GenAI showcase, because the evaluation set will already exist.

## 19. Risks

| Risk | Response |
|---|---|
| Too many false alarms | Whole-word matching, confidence levels, measured precision, only new issues fail |
| A clean report is taken as legal compliance | Fixed footer: "Flags points to review. Not legal advice and not proof of compliance." No score |
| A mapping is wrong | Official source, `verified` and `certainty` on each entry; seek review by a privacy lawyer |
| A scanner's output changes | Pinned versions and saved-output tests |
| A scanner is compromised | Section 14 |
| Gitleaks stops getting patches | Adapter; Betterleaks is the first candidate |
| Thin code checks outside Python | Coverage section in each report; new languages as contributor work |
| Too much for one maintainer | Small core, plugins, limited scope |
| Overlap with other tools | Use them where possible; the README compares honestly and sends people to them when they fit better |

## 20. What is and isn't verified

**Checked on 20 December 2026**
- Licences of the tools in section 7, and the versions of Gitleaks, Trivy and Opengrep, from their repositories
- The Semgrep Rules License text, and the Commons Clause notice in `opengrep-rules`
- DPDP sections 5, 6(1), 8(2), 8(5), 8(7), 9(1) and 16(1), against a copy of the Act on meity.gov.in
- GDPR article numbers and titles, on gdpr-info.eu, which is not an official EU site
- The statements in section 6, from READMEs, repository data and the linked issues. Star counts are rounded

**Not checked**
- The 13 May 2027 date, against the Gazette. Several law-firm summaries and Vettam's README, which cites G.S.R. 843(E), give it.
- DPDP **Rules** numbers, so none are in the mapping. Vettam's repository keeps Gazette copies that can be used to check them.
- GDPR wording, against EUR-Lex. Those entries start as `verified: false`.
- The command options of each scanner
- How well Opengrep's tracking handles Django code. Weekend 1 tests it.
- The mapping itself. Nobody qualified has reviewed it.
- The licence reasoning in section 7. It is our reading, not a lawyer's.

## 21. Calls made for the owner to check

1. Opengrep instead of Semgrep, with only our own rules
2. Bandit as a fourth scanner, for general Python security
3. `THIRD_PARTY.md` and download-only scanners, rather than bundling them
4. Python-only code checks in version 1
5. A failed or missing scanner stops the build (exit code 3)
6. Only new findings of `high` or above, with medium or high confidence, fail a build
7. Findings from new or changed checks only warn until the baseline is updated
8. No code snippets in reports
9. No AI inside version 1. AI triage comes later, once there are labels to measure it with
10. The README sends people to other tools when those fit better

## 22. Name

**trustbutaudit**, picked by the owner on 20 December 2026. It plays on "trust, but verify": use AI, but check it.

Checked that day: no package of this name on PyPI or npm, no GitHub repository found, and no site at .com, .io, .dev or .ai.

**Open risk:** "TRUST BUT VERIFY" is a US trademark for monitoring computer systems for security purposes (registration 3371855, FairWarning IP, LLC). Third-party databases list it as registered and renewed. The wording differs and the phrase is common, but the field is close. The trademark registers (USPTO, IP India, TMview) must be searched before the first public release, and a trademark lawyer asked before any paid version. `trustitwith` is the fallback name.
