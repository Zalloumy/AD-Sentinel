# UI Maintenance Patch (AD-Sentinel 3.0)

This patch works from the AD-Sentinel 3.0 ZIP. It intentionally avoids changes to the Active Directory audit engine, remediation protections, application APIs, or database schema.

## Fixes

1. **Avatars.** The `.brand` logo styling was accidentally applied to avatar elements, adding grid columns and padding. Logo styles are now restricted to anchor branding; initials retain their intended dimensions.
2. **Account menu.** The menu is positioned outside the scrolling navigation rail so it is not clipped. It stays within the viewport on desktop and narrow screens.
3. **Themes.** Light, Dark, and System remain persistent. Changes from either the account menu or Settings update both controls. System uses the browser/OS `prefers-color-scheme` preference.
4. **Responsive layouts.** Widened desktop workspaces, added minimum-width safeguards and balanced padding in task details to reduce layout overflow. Settings retains a narrower reading width.

## Checks performed in the patch environment

- Python unit tests: **55 passed** using `python -m unittest discover -s tests -p 'test_*.py'`.
- JavaScript syntax: checked with Node for every frontend JavaScript file.
- Static Chromium CSS checks: **28 passed** across 1920px, 1440px, 1024px and 390px, including avatar sizes, menu width, horizontal document overflow and light/dark/system CSS tokens. This was a static DOM rendering harness, not an end-to-end app test.
- Full Playwright end-to-end navigation: **not executed successfully** in this environment because the browser is blocked from visiting localhost URLs (`ERR_BLOCKED_BY_ADMINISTRATOR`). The end-to-end script was extended with relevant regressions and should be run on your local Windows machine.
- PowerShell and live Active Directory: **not run**. No real directory access or modifications are part of this patch.

## Windows verification

Extract to a new directory and run `start-demo.bat` for synthetic data. Test the light/dark/system appearance, open the account menu, switch to the Work Queue and open a task, and inspect the UI at 100% zoom and at mobile dimensions. Run `run-tests.bat` for the available Windows tests. Do not run the real AD assessment on a domain controller until the PowerShell offline tests are independently validated.
