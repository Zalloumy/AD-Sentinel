# Validation status

AD-Sentinel 3.0 is a **student security engineering prototype**. The interactive demo uses fictional identities and findings. No production security certification is claimed.

## Independently checked while preparing this repository (2026-11-17)

| Check | Outcome | Scope |
|---|---|---|
| Python standard-library unit/API tests | **55 passed** | `python -m unittest discover -s tests -q` on Python 3.13, Linux container |
| Frontend JavaScript syntax | **Passed** | `node --check` on all `src/app/static/js/*.js` and `views/*.js` |
| PowerShell lexical checker | **9 files passed** | Finds obvious textual problems, **not** a PowerShell parse or runtime test |
| Browser end-to-end | **Not completed here** | Chromium navigation to 127.0.0.1 blocked by execution environment (`ERR_BLOCKED_BY_ADMINISTRATOR`) |
| PowerShell parser/runtime/offline test scripts | **Not run** | Requires independent validation on Windows |
| Live Active Directory / Server Backup / SMTP / Ollama model | **Not run** | Not covered by these checks |

Previous developer release notes report that 77 browser checks passed in a separate Chromium environment; this package's independent preparation **did not reverify** those results.

## Safe verification sequence

1. Run `start-demo.bat` on a trusted Windows PC using synthetic demo data and verify that the six main screens, investigation tabs, controls and PDF exports work.
2. Run Python unit tests using `py -3 -m unittest discover -s tests -v`.
3. Run the standalone PowerShell syntax test first on an **isolated non-domain-controller** Windows machine.
4. Review the offline PowerShell test scripts and their intended isolation before executing them.
5. Do not run `src/Invoke-SentinelAssessment.ps1` or lab-user/group-changing scripts against live/production AD without independent expert review, a lab snapshot/backup and explicit authorization.

**Important:** Investigation checklist states represent human attestations. A note claiming an access problem was fixed is not equivalent to proof from a subsequent directory scan. The backup safety gate is preview-only and deliberately remains blocked.
