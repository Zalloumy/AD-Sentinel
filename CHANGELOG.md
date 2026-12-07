# Changelog

## 3.0.0 - UI maintenance fixes (November 2026)

- Fixed an unintended CSS collision between the logo's `.brand` class and the branded account / employee avatars. Branded avatars now respect their declared dimensions.
- Moved the account popover out of the scrolling navigation rail; it is positioned within the visible viewport, including on narrow screens.
- Synchronized the Light / Dark / System selectors in Settings and the account menu. System follows the operating system's preferred color scheme.
- Widened desktop workspaces and improved panel min-width, padding and text wrapping to reduce unintended clipping.
- Added browser regression checks for theme synchronization, account popover fit and avatar sizing; the existing Python security and API logic is unchanged.
- Only frontend CSS/JavaScript and browser-test infrastructure were modified. The AD/PowerShell engine was not edited or executed.
- Browser test now runs 84 checks (was 77).

## 3.0.0 - interface redesign

The scan engine, database, sign-in, roles, CSRF checks and every 2.2 feature are unchanged. This release replaces the interface.

### Design
- New layout: a light navigation rail, a search bar and one content surface. Sections are separated by spacing and
  hairlines instead of cards. One petrol accent colour, system typefaces (Segoe UI on Windows), light and dark themes.
- Original brand mark (a keyhole that is also a person) and favicon.
- Evidence states use shape-coded marks, severity and priority use a four-bar mark, and citations are small chips.
- Works at desktop, tablet and phone widths. Loading, empty, error and success states on every screen.

### Screens
- **Overview:** leads with the open investigation and a four-step sequence of what happened, then posture with a
  score trend and severity bar, findings to fix first, and overdue work.
- **Work queue:** list grouped by due date with a detail pane beside it. Status, owner, priority, due date and
  notes are edited in place. Arrow keys move through the list.
- **Identities:** directory grouped into people, administrator and service accounts, with a full profile page.
- **Findings:** likelihood x impact matrix that filters the list, and a detail panel with rating, controls and tracking.
- **AI Analyst:** conversation with suggested questions, short cited answers and a collapsible evidence panel.
- **Reports:** list of reports with a live preview and download buttons that confirm success.
- **Investigation:** fixed case header with five tabs (Summary, Evidence, Checklist, Timeline, Tasks).
- **Settings (new):** theme, scan source and coverage, AI model status, protections, session and the activity log.
  Scan import and the activity log moved here from Reports.

### Backend support (small)
- `/api/ai/explain` accepts a `focus` and returns a short `answer` and suggested questions. Typed questions are
  matched to a topic by rules when no model is used, and the answer says so.
- New read-only `/api/system` for the Settings screen. It returns no paths, tokens or passwords.
- Report print views may be framed by the application itself so they can be previewed. Every other response
  still sends `frame-ancestors 'none'` and `X-Frame-Options: DENY`.

### Tests
- 55 Python tests (6 new). Browser test rewritten for the new interface: 77 checks.

## 2.2.0 - submission release

### Reliability and Windows
- Windows: the port is bound exclusively, so another process cannot share it. The launcher finds the next
  free port, checks the Python version and opens the browser. `start-demo.bat` prefers the `py` launcher and
  explains a missing Python. New `run-tests.bat`.
- The demo database rebuilds itself when it was seeded on a different day, so relative dates and overdue counts stay correct.
- Every request body is read before it is answered, so a rejected request cannot corrupt the next one on the same connection.
- Scan engine: HR-separated people with no account are no longer reported as orphaned HR records.
- Demo data: account status now describes the state at scan time ("14 days after separation"); a contractor task no longer implies a directory change.
- New `tests/Test-PowerShellSyntax.ps1` (real parser, Windows) and `tools/check_powershell_lexical.py` (no PowerShell needed).

### Security
- The activity log no longer records whatever was typed as a username on a failed sign-in (it could have been a password).
- Login throttle memory is bounded.
- Removed the hard-coded lab password from `scripts/Add-SentinelLabTraps.ps1`; tests now generate throw-away passwords.
- New tests check that no page uses inline scripts, inline styles, `innerHTML` or `eval`.

### Interface
- Refined all six screens with Fluent 2-inspired design: app bar with search, icon navigation with an AI status footer,
  user menu, light, dark and system themes, 4 px controls, 8 px cards, Segoe UI type ramp, consistent data grids and badges.
- Phone and tablet widths get a collapsible navigation drawer. Drawers trap focus, dialogs focus their first field,
  every page has a skip link, and `/` focuses search with arrow-key navigation through the results.
- Tasks, findings and searches have direct links (`#/queue/12`, `#/findings/3`).
- Developer-oriented wording removed from normal screens; demo, AI-availability and evidence-state indicators kept.
- The sign-in page explains demo mode instead of showing a form that cannot work there.

### AI Analyst
- New `/api/ai/status`: ready, not running, model not installed, off, or blocked (endpoint not on this computer).
- Labels are explicit: "AI response, model-name" or "Rule-based summary, no AI used". When the model was requested
  but not used, the reason is shown (not running, timed out, answer could not be tied to evidence).
- Statements naming accounts that do not appear in the evidence are removed, along with invented IDs and uncited claims.
- Citations are clickable and jump to the evidence row. Explanations can be copied as text, and a slow request can be stopped.
- Verified with a simulated Ollama server in unit and browser tests.

### Documentation
- README with Windows launch steps, test results and known limitations; architecture diagram; 12-minute demo script; screenshots.

## 2.1.0
- Fixed the invalid `RootDomainSid` lookup, MockData handling, offline isolation, false grades on failed modules,
  synthetic date tags, training reminders and due dates, missing risk fields, and paths.
- New Python application with SQLite, the six screens, the offboarding investigation and the AI Analyst.
