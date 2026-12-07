# AD-Sentinel

[![Download AD-Sentinel 3.0.0](https://img.shields.io/badge/Download%20ZIP-v3.0.0-167D68?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Zalloumy/AD-Sentinel/archive/refs/heads/main.zip)

**Version 3.0.0** · Python 3.10+ · [Quick start](#quick-start)

AD-Sentinel is an Active Directory security auditing project I built for small healthcare clinics.

I started this project because employee accounts can remain active long after someone leaves a company. I wanted to make it easier for IT teams to spot these problems, understand the risks and keep track of what needs to be fixed.

The project combines a PowerShell audit engine with a Python web application. It is designed to identify inactive accounts, unnecessary administrator privileges, weak password settings and other access risks. The dashboard brings findings, account details, investigations and reports into one place.

One of my main goals was to make sure that marking a task as done is not confused with verifying that a security issue has been fixed.

The dashboard runs locally, and the included demo uses fictional clinic data. Suggested fixes are previews for manual review, not automatic changes to Active Directory.

![Overview](docs/screenshots/overview.png)

## Quick start

**Requirement:** Python 3.10 or newer. The demo does not require Active Directory, a virtual machine or an AI model.

### Windows

1. Install [Python](https://www.python.org/downloads/) if needed. Select **Add python.exe to PATH** during installation.
2. Select **Code → Download ZIP** on this repository.
3. Right-click the ZIP and select **Extract All**. You can extract it anywhere, such as Downloads, Documents or Desktop.
4. Open the extracted folder. Windows may create two folders named `AD-Sentinel-main`. If so, open the inner folder until you can see `run_app.py`, `start-demo.bat`, and `tests`.
5. Double-click `start-demo.bat`. Keep the console window open while using the application in your browser.

A common folder layout after extraction is:

```text
Downloads/
  AD-Sentinel-main/
    AD-Sentinel-main/       <-- Open this folder
      start-demo.bat
      run_app.py
      tests/
      src/
```

If your ZIP extracts into a single `AD-Sentinel-main` folder, use that folder instead.

### PowerShell

You do not need to move the project to a particular location or open PowerShell as administrator.

1. In File Explorer, open the folder containing `run_app.py`. Open any additional nested folders until you see the file.
2. Click the File Explorer address bar, type `powershell` and press Enter. PowerShell will open in that exact folder.
3. Check that you are in the right place:

```powershell
Test-Path .\run_app.py
```

If the result is `True`, start the application:

```powershell
py -3 run_app.py --demo
```

If the result is `False`, return to File Explorer and locate the folder containing `run_app.py` before trying again.

If PowerShell is already open elsewhere, copy the project folder's full path from File Explorer and use `Set-Location -LiteralPath` followed by that path in quotes. For example, if you extracted the ZIP into Downloads:

```powershell
Set-Location -LiteralPath "$env:USERPROFILE\Downloads\AD-Sentinel-main"
```

If `Test-Path .\run_app.py` returns `False` and you see a second `AD-Sentinel-main` folder, enter it:

```powershell
Set-Location .\AD-Sentinel-main
Test-Path .\run_app.py
```

These paths are examples; use the actual extracted folder on your computer. Run the launch and test commands only from the folder containing `run_app.py`.

The console prints the local browser address and demo sign-in links for **Administrator** and **Auditor**. Keep the console open. If port 8765 is occupied, the app selects another free port up to 8774.

The demo uses fictional clinic data. Use `--demo --reset` to restore the original demo records; this removes existing changes to the demo database.

On macOS or Linux, open a terminal in the extracted project folder and run `bash start-demo.sh`.

## Try the demo

- Open **Overview** and select **Continue investigation**.
- Review the **Evidence**, **Checklist**, **Timeline**, and **Tasks** tabs of the fictional offboarding case.
- Open **Findings** to inspect a risk rating and suggested manual fix.
- Open **Reports** to preview and download a report.
- To run the automated Python checks, follow the Tests section below.

The demo and Python tests do not require a domain controller or an AI model. The demo is a separate mode from the live assessment engine.

## Features

| Screen | What you can do |
|---|---|
| **Overview** | See the open investigation first, then the posture score with its trend, the findings to fix first and overdue work |
| **Work queue** | Filter tasks by status, owner and priority; open a task beside the list to change status, owner, due date and add notes |
| **Identities** | Search the account directory; open a profile with findings, tasks, group access and a timeline that marks unverified events |
| **Findings** | Use the likelihood x impact matrix and filters to narrow the list; open a finding for its rating, control mapping and manual fix |
| **AI Analyst** | Pick a subject, ask short questions and check each statement against the evidence panel beside the conversation |
| **Reports** | Preview the summary and investigation reports before downloading PDF, CSV or JSON |
| **Settings** | Theme, scan source and coverage, AI model status, protections, session and the activity log |

### Employee offboarding

The demo follows a medical records employee who has left a clinic but still has an enabled directory account. You can review the case, look at the available evidence, track missing confirmations and assign follow-up tasks. The investigation includes a checklist, timeline and downloadable PDF report.

### AI Analyst

The analyst helps explain findings using the evidence available in the application. Answers cite numbered evidence records. If no local AI model is available, the application uses built-in rules and displays **"Rule-based answer. No AI model was used."** Suggested questions and typed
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

More screenshots, including the dark theme and mobile layouts, are available in [`docs/screenshots`](docs/screenshots).

## Architecture

[![System architecture](docs/system-architecture.svg)](https://raw.githubusercontent.com/Zalloumy/AD-Sentinel/main/docs/system-architecture.svg)

[View the SQLite database diagram](docs/database-erd.svg) · [Open the full-size system diagram](https://raw.githubusercontent.com/Zalloumy/AD-Sentinel/main/docs/system-architecture.svg)

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for components, data flow and the security model.

## Active Directory lab integration

The assessment engine is designed to collect directory information and export it as JSON for import into the dashboard. Live assessment and import have not been validated end to end for the version in this repository. Use an isolated lab and review the offline test results before attempting any real assessment. Do not use it in production.

Paths, thresholds and the admin allow-list are in `config/sentinel.config.json`. `legacy/phase1/` holds the
original lab setup script that creates the synthetic clinic accounts.

## Tests

These results refer to the 3.0 version currently in this repository. See [validation notes](docs/VALIDATION.md) for the checks performed and their limitations.

### Python tests

Open PowerShell from the extracted project folder as described in Quick start. Confirm that the tests folder is present:

```powershell
Test-Path .\tests\test_app.py
```

When this returns `True`, run:

```powershell
py -3 -m unittest discover -s tests -v
```

The current 3.0 release contains 55 Python tests. A successful run ends with `OK`. These tests do not require Active Directory or Ollama.

### Additional validation

The optional browser suite requires Playwright and Chromium. See [validation notes](docs/VALIDATION.md) for scope and results.

The PowerShell parser and runtime tests are separate from the Python tests. Review the scripts and use an isolated Windows test machine, not a production domain controller. The PowerShell runtime checks for this repository version have not been completed.

### Results for this release

| Suite | Result | Where it ran |
|---|---|---|
| Python unit, API, database, export tests (55) | **Passed** | Linux, Python 3.11, 3.12 and 3.13 |
| Original portal self-test | **Passed** | same |
| Browser end-to-end (84 checks: every screen, phone and tablet widths, both roles, a simulated Ollama server) | **Passed** | Headless Chromium on Linux |
| JavaScript syntax (`node --check` on every UI module) | **Passed** | Node 22 on Linux |
| PowerShell lexical check (9 files) | **Passed** | Python tool; not a full parse |
| `Test-PowerShellSyntax.ps1`, `Test-BackupSafetyGate.ps1`, `Test-OfflineAssessment.ps1` | **Not run** | No PowerShell in the build environment |

## Testing and limitations

- **PowerShell has not been executed** in this release's build environment. The scan engine changes were
  checked by review and a lexical checker only.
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

Release history is in [CHANGELOG.md](CHANGELOG.md). Notes on the latest UI fixes are in [docs/UI_MAINTENANCE.md](docs/UI_MAINTENANCE.md).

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
docs/                      architecture, demo script, validation notes, screenshots
demo/                      sample scan file (synthetic); the demo database is created in demo/data/
legacy/phase1/             original Phase 1 lab setup and audit scripts
```

## License

MIT. See [LICENSE](LICENSE).
