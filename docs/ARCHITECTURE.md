# Architecture

[![System architecture](system-architecture.svg)](https://raw.githubusercontent.com/Zalloumy/AD-Sentinel/main/docs/system-architecture.svg)

## Database relationships

[![SQLite schema](database-erd.svg)](https://raw.githubusercontent.com/Zalloumy/AD-Sentinel/main/docs/database-erd.svg)

The database diagram shows selected columns from [`src/app/db.py`](../src/app/db.py). Solid lines denote declared foreign keys; dashed lines denote application-level relationships.

The original flowchart source is [`architecture.mmd`](architecture.mmd) (Mermaid).

## Two halves

**Scan (PowerShell, on the domain controller).** `Invoke-SentinelAssessment.ps1` takes one read-only snapshot
of the directory, then runs five audit modules over it:

| Module | Checks |
|---|---|
| A, inactivity | dormant accounts (90 / 180 days), provisioned but never used |
| B, privileged access | Domain, Enterprise and Schema Admins and other tier-0 groups, including nested and primary-group membership |
| C, credentials | domain password and lockout policy; never-expiring, not-required and reversible passwords |
| D, Kerberos | Kerberoastable SPNs, AS-REP roastable accounts |
| E, workforce | HR ledger reconciliation: overdue or missing training, HR-separated staff with enabled accounts, orphaned HR records |

Each finding gets a severity (which sets the 0-100 posture score), a 5 x 5 contextual risk
(likelihood x impact, which sets the order of work), STRIDE and CIA tags, and HIPAA / PCI DSS mappings.

Two gates protect the result:

- **Coverage gate.** If any module fails or the scan saw no accounts, there is no score and the grade is
  `INCOMPLETE`. If a module was skipped or ran with reduced input, the score is marked provisional.
  The application re-checks this when it imports a scan.
- **Backup safety gate.** It fails closed: it reports `BLOCKED` unless a recent, healthy, System State backup is
  found. Even then, remediation stays preview-only in this release.

After the audit modules, the orchestrator runs these steps in order:

1. Backup safety gate (`Test-SentinelBackupSafetyGate`), then a remediation plan (`Invoke-SentinelRemediation`)
   that only returns the commands it would run, marked "Read-Only Preview".
2. Comparison with the previous scan (`Compare-SentinelScanHistory`): new, resolved and unchanged findings.
3. Recent security events from the domain controller log (`Get-SentinelSecurityEvents`), unless mock events are supplied.
4. Notifications (`Send-SentinelNotifications`), skipped with `-SkipNotifications` and never sent in offline tests.
5. Training follow-up queue from the HR ledger (`Update-SentinelTrainingWorkflow`).
6. Output: `Sentinel_Assessment_Latest.json` (imported by the application), a dated history copy, a CSV of
   findings, a standalone `AD-Sentinel-Dashboard.html`, and an optional scan-time AI summary
   (`src/ai/invoke_ai_summary.py`, skipped with `-SkipAI`).

All of these can run offline with `-MockData`, `-SimulatedBackupSets`, `-MockSecurityEvents` and `-OfflineTestRoot`,
which is how `tests/Test-OfflineAssessment.ps1` exercises the full scan without a domain controller.

**Application (Python, standard library only).** It runs on any machine, binds to `127.0.0.1` and stores its
data in SQLite.

| File | Role |
|---|---|
| `ingest.py` | validates a scan document, fills missing risk fields from the catalog (and marks them as estimates), withholds the grade when coverage is incomplete |
| `db.py` | SQLite store: scans, identities, findings, events, tasks, comments, investigations, evidence, checks, activity log |
| `server.py` | routes, sessions, roles, CSRF checks, Host-header check, JSON API, downloads, read-only system status |
| `schemas.py` | strict validation of every request body (unknown fields rejected, types and lengths enforced) |
| `ai_analyst.py` | evidence packs, rule-based summaries, focused answers, optional local model call, grounding checks |
| `reports.py`, `pdf_writer.py` | PDF (no third-party library), print views, CSV with formula-injection protection |
| `demo_data.py` | the synthetic clinic, written in the same JSON shape as a real scan and loaded through `ingest.py` |
| `static/` | the browser UI: ES modules, no framework, no inline scripts or styles. `js/main.js` is the shell and router, `js/ui.js` and `js/charts.js` hold shared components, `js/views/` has one file per screen |

`catalog.json` is generated from the PowerShell module by `tools/export_catalog.py`. A test fails if the two drift apart.

## Security model

| Control | How |
|---|---|
| Network exposure | binds to 127.0.0.1 only; requests with a non-loopback `Host` header are refused (DNS rebinding); on Windows the port is bound exclusively |
| Authentication | salted PBKDF2-HMAC-SHA256 (310,000 iterations) from the original portal; demo mode uses one-time-per-run sign-in links instead of passwords |
| Brute force | five failed sign-ins for a username lock it for a minute; failed attempts log only real account names, never what was typed |
| Sessions | HMAC-signed, HttpOnly, SameSite=Strict cookie, one-hour lifetime, revoked on sign-out |
| Authorization | Administrator can change application data; Auditor is read-only (enforced on the server) |
| CSRF | every state-changing request needs the session's token in `X-CSRF-Token`, and JSON content |
| Output safety | UI builds DOM nodes as text (no `innerHTML`); strict Content-Security-Policy with no inline scripts or styles; report HTML escaped; CSV cells that start with `= + - @` are neutralised |
| Framing | every response sends `frame-ancestors 'none'` and `X-Frame-Options: DENY`, except the two report print views, which allow the application's own Reports screen (`'self'`, `SAMEORIGIN`) to preview them |
| Audit trail | sign-ins, every change, AI requests and report downloads go to the activity log |
| Directory safety | the application has no code that writes to Active Directory; the PowerShell remediation function returns previews only |
| AI data | the model endpoint must be loopback; scan data never leaves the machine |

## AI Analyst flow

1. Build an **evidence pack**: numbered items (`E1`, `C3`, `F2` ...) each with a source and a state:
   verified, observed by scan, not verified, no evidence, conflict or not checked.
2. Without a model, or if the model fails: a **rule-based summary** sorts the pack into verified and open items.
   It is labelled "Rule-based summary, no AI used".
3. With a model: the prompt holds only the pack. The reply must be JSON, and each statement is kept only if its
   citations exist, its "verified" citations are confirmed evidence, and it names no IDs or accounts outside the pack.
   Open items the model skipped are added back. It is labelled "AI response" with the model name.
4. The result records the source, the model, any fallback reason and how many statements were removed.
5. A short **answer** is cut from the validated result for the question asked: summary, what is confirmed, what is not,
   next steps or why it matters. Typed questions are matched to one of these by keyword rules, never by a model that was not used.

## Offboarding investigation data

`cases` holds the investigation. `case_evidence` holds items with a state, `case_checks` holds the verification
checklist, and `events` holds the person's timeline. Alerts are derived on each read (conflicts, required checks
not verified, evidence not on file), so they cannot drift from the evidence.
