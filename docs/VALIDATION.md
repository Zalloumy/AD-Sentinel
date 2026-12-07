# Validation status

AD-Sentinel 3.0 is a **student security engineering prototype**. The interactive demo uses fictional identities and findings. No production security certification is claimed.

## Checks run on the final version (2026-12-06)

| Check | Outcome | Scope |
|---|---|---|
| Python standard-library unit/API tests | **55 passed** | `python -m unittest discover -s tests -v` on Python 3.13, Linux |
| Browser end-to-end | **84 passed, 0 failed** | `python tests/e2e_browser.py`, headless Chromium (Playwright 1.63), Linux |
| Frontend JavaScript syntax | **Passed** | `node --check` on all `src/app/static/js/*.js` and `views/*.js` |
| PowerShell lexical checker | **9 files passed** | Finds obvious textual problems, **not** a PowerShell parse or runtime test |
| PowerShell parser/runtime/offline test scripts | **Not run** | Requires Windows; see the sequence below |
| Live Active Directory / Server Backup / SMTP / Ollama model | **Not run** | Not covered by these checks |

The browser test covers every screen, phone and tablet widths, the Administrator and Auditor roles (including
server-side rejection of Auditor writes), sign-out, and a simulated Ollama server that returns a statement
citing missing evidence, which the grounding checks remove.

## Safe verification sequence

1. Run `start-demo.bat` on a trusted Windows PC using synthetic demo data and verify that the six main screens, investigation tabs, controls and PDF exports work.
2. Run Python unit tests using `py -3 -m unittest discover -s tests -v`.
3. Run the standalone PowerShell syntax test first on an **isolated non-domain-controller** Windows machine.
4. Review the offline PowerShell test scripts and their intended isolation before executing them.
5. Do not run `src/Invoke-SentinelAssessment.ps1` or lab-user/group-changing scripts against live/production AD without independent expert review, a lab snapshot/backup and explicit authorization.

**Important:** Investigation checklist states represent human attestations. A note claiming an access problem was fixed is not equivalent to proof from a subsequent directory scan. The backup safety gate is preview-only and deliberately remains blocked.
