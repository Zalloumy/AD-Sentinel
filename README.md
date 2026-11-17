# AD-Sentinel

[![Static and unit checks](https://github.com/Zalloumy/AD-Sentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/Zalloumy/AD-Sentinel/actions/workflows/tests.yml)

**Project status:** educational prototype; the GUI demo uses synthetic data. [Verified tests and limitations](docs/VALIDATION.md) · [Security guidance](SECURITY.md).


Identity security and IT follow-up for small healthcare clinics and the IT providers who support them.

A read-only PowerShell scan audits an on-premises Active Directory domain for dormant accounts,
excess admin rights, weak credentials, Kerberos exposure and overdue security training, and maps each
result to HIPAA Security Rule and PCI DSS controls. A local Python application turns the results into a
work queue, identity timelines, an offboarding investigation with evidence tracking, evidence-grounded
AI explanations and printable reports.

**AD-Sentinel never changes Active Directory.** Every fix is shown as a preview for a person to approve and
carry out by hand. The backup safety gate fails closed, and the application only listens on `127.0.0.1`.

![Overview](docs/screenshots/overview.png)

## Run the demo on Windows

You need Python 3.10 or newer. Nothing else needs to be installed.

1. Install Python from <https://www.python.org/downloads/>. During setup, tick **Add python.exe to PATH**.
2. Unzip the project to a folder, for example `C:\AD-Sentinel`.
3. Double-click **`start-demo.bat`**.
4. A console window opens and your browser signs you in as the administrator.
   Keep the console window open while you use the demo.

To start it from PowerShell instead:

```powershell
cd C:\AD-Sentinel
py -3 run_app.py --demo --reset
```

The console prints two sign-in links: **Administrator** (can edit) and **Auditor** (read-only). They work only
while that window is open. If port 8765 is busy, the next free port up to 8774 is used and printed.

Everything in the demo is synthetic. `--reset` rebuilds the demo data. The demo also rebuilds itself
automatically when it was last seeded on a different day, so dates and overdue tasks stay consistent.

On macOS or Linux: `./start-demo.sh`.

## What it does

| Screen | What you can do |
|---|---|
| **Overview** | See the open investigation first, then the posture score with its trend, the findings to fix first and overdue work |
| **Work queue** | Filter tasks by status, owner and priority; open a task beside the list to change status, owner, due date and add notes |
| **Identities** | Search the account directory; open a profile with findings, tasks, group access and a timeline that marks unverified events |
| **Findings** | Use the likelihood x impact matrix and filters to narrow the list; open a finding for its rating, control mapping and manual fix |
| **AI Analyst** | Pick a subject, ask short questions and check each statement against the evidence panel beside the conversation |
| **Reports** | Preview the summary and investigation reports before downloading PDF, CSV or JSON |
| **Settings** | Theme, scan source and coverage, AI model status, protections, session and the activity log |

**Offboarding investigation (OFF-2026-014).** A synthetic medical records clerk left the clinic, but her
account is still enabled and shows a sign-in four days later. The investigation workspace keeps the person, the
key dates and verification progress in a fixed header, with five tabs: Summary (what is blocking closure),
Evidence (15 items, each marked verified, not verified, no evidence or conflicting), Checklist (8 verifications),
Timeline and Tasks. Marking a check as verified requires a note saying what the confirmation is based on.
The case report downloads as a PDF.

**AI Analyst.** Each answer is built from a numbered evidence pack and cites it. With no model, built-in rules
write the answer and it is labelled **"Rule-based answer. No AI model was used."** Suggested questions and typed
questions are matched to a topic by rules (what is confirmed, what is not, next steps, why it matters). If [Ollama](https://ollama.com) is running locally,
the model's answer is shown as **"AI response"** with the model name, but only after these checks:

- every statement must cite evidence that exists;
- "verified" statements may only cite verified or scan-observed evidence;
- statements naming finding IDs or accounts that are not in the evidence are removed;
- compliance or certification claims are removed;
- open items the model skipped are added back.

Removed statements are counted on screen. If nothing usable is left, or the model is not running or too
slow, the rule-based summary is shown with the reason. The model endpoint must be on this computer.

To try the local model: install Ollama, run `ollama pull llama3.2:3b`, then start the demo without
`--no-ai`. The navigation footer shows **Local AI ready**, **Local AI not running** or **Rule-based answers**.

| Investigation | AI Analyst with a local model (simulated test server) |
|---|---|
| ![Investigation](docs/screenshots/investigation.png) | ![AI Analyst](docs/screenshots/ai-analyst-local-model.png) |

Every screen is in [`docs/screenshots`](docs/screenshots), including dark theme, tablet and phone widths. The screenshots
were captured on Linux, where the interface falls back to the Inter typeface. On Windows it uses Segoe UI.

## Architecture

![Architecture](docs/architecture.svg)

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for components, data flow and the security model.

## Use with a real lab

This requires a Windows Server domain controller in an **isolated lab**. Do not point it at a production domain.

```powershell
# 1. On the domain controller, as an administrator (read-only scan)
cd C:\AD-Sentinel
Unblock-File -Path .\src\*.ps*, .\tests\*.ps1     # if the ZIP was downloaded
powershell -ExecutionPolicy Bypass -File .\src\Invoke-SentinelAssessment.ps1

# 2. Create the application passwords once (stored only as salted hashes)
py -3 run_app.py --init-credentials

# 3. Start the application, sign in, then Settings > Data and scan > Import the latest scan
py -3 run_app.py
```

Paths, thresholds and the admin allow-list are in `config/sentinel.config.json`. `legacy/phase1/` holds the
original lab setup script that creates the synthetic clinic accounts.

## Tests

Double-click **`run-tests.bat`**, or run:

```powershell
py -3 -m unittest discover -s tests -v                                   # 55 Python tests
powershell -ExecutionPolicy Bypass -File tests\Test-PowerShellSyntax.ps1 # real PowerShell parser
powershell -ExecutionPolicy Bypass -File tests\Test-BackupSafetyGate.ps1 # backup gate, synthetic
powershell -ExecutionPolicy Bypass -File tests\Test-OfflineAssessment.ps1 # full scan on mock data
py -3 tests\e2e_browser.py        # optional: needs  pip install playwright  and  python -m playwright install chromium
py -3 tools\check_powershell_lexical.py  # lexical check when PowerShell is not available
```

The PowerShell tests use injected mock data only. They do not import the ActiveDirectory module,
contact a domain controller, send mail or call an AI endpoint.

### Results for this release

| Suite | Result | Where it ran |
|---|---|---|
| Python unit, API, database, export tests (55) | **Passed** | Linux, Python 3.11, 3.12 and 3.13 |
| Original portal self-test | **Passed** | same |
| Browser end-to-end (77 checks: every screen, phone and tablet widths, both roles, a simulated Ollama server) | **Passed** | Headless Chromium on Linux |
| PowerShell lexical check (9 files) | **Passed** | Python tool; not a full parse |
| `Test-PowerShellSyntax.ps1`, `Test-BackupSafetyGate.ps1`, `Test-OfflineAssessment.ps1` | **Not run** | No PowerShell in the build environment |

## Known limitations

- **PowerShell has not been executed** in this release's build environment. The scan engine changes were
  checked by review and a lexical checker only. Run the three PowerShell tests on Windows first.
- **Not tested against live systems:** Active Directory, Windows Server Backup, event logs, SMTP, the scheduled
  task, a real Ollama model, and import of a scan file from a real lab.
- **Windows:** the batch files and paths were written for Windows but checked on Linux only.
- **Fixes are previews only.** There is no automatic remediation, and the backup gate never reports "allowed".
- **"Verified" in an investigation is an attestation**: a person recorded a confirmation and what it is based on.
- **The application serves plain HTTP on 127.0.0.1.** Do not expose it to a network.
- **Typed questions without a model are matched to a topic by keywords.** A question the rules cannot match gets the standard summary, and the answer says so.
- **Browsers tested:** Chromium only. Firefox and Safari were not run.
- **The AI checks catch invented IDs, account names and uncited statements**, but cannot prove that a
  correctly cited sentence is a faithful summary. Read model output as a draft.
- **This is a technical check tool.** It does not certify HIPAA or PCI DSS compliance and is not a HIPAA risk analysis.


### UI maintenance fixes

The UI maintenance package corrects branded avatar sizes, account-menu clipping, theme-selector synchronization, and several layout overflow issues. See [UI Maintenance Notes](docs/UI_MAINTENANCE.md) for verification results and remaining browser/Windows testing limitations.

## Repository layout

```
run_app.py                 start the application (loopback only)
start-demo.bat / .sh       one-click synthetic demo
run-tests.bat              run every test available on Windows
config/                    sentinel.config.json (no secrets; passwords go to portal_users.json, git-ignored)
src/AD-Sentinel.Core.psm1  read-only audit engine, risk scoring, coverage and backup gates
src/Invoke-SentinelAssessment.ps1   scan orchestrator
src/ai/                    scan-time summary script (Ollama or rule-based)
src/portal/                original read-only portal; its credential and session code is reused
src/app/                   application: server, SQLite store, ingest, schemas, AI analyst, reports, UI
scripts/                   lab helper and scheduled-task registration (not run by anything here)
tests/                     Python, browser and PowerShell tests
tools/                     catalog export, PowerShell lexical checker
docs/                      architecture, demo script, screenshots
legacy/phase1/             original Phase 1 lab setup and audit scripts
```

## License

MIT, see [LICENSE](LICENSE). Change it if your course or employer requires something else.
