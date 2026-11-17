#!/usr/bin/env python3
"""Browser end-to-end check of the synthetic demo (optional; needs Playwright + Chromium).

    pip install playwright && python -m playwright install chromium
    python tests/e2e_browser.py                 # run the checks
    python tests/e2e_browser.py --screenshots   # also refresh docs/screenshots/*.png

Starts its own demo server on a free local port, drives a headless browser through every
screen and the offboarding workflow, and fails on any console error. Synthetic data only.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "docs" / "screenshots"

try:
    from playwright.sync_api import Page, sync_playwright
except ImportError:  # pragma: no cover - optional tool
    print("SKIPPED: Playwright is not installed (pip install playwright && python -m playwright install chromium).")
    sys.exit(0)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Checks:
    def __init__(self) -> None:
        self.passed = 0
        self.failed: list[str] = []

    def ok(self, condition: bool, label: str) -> None:
        if condition:
            self.passed += 1
            print(f"  [PASS] {label}")
        else:
            self.failed.append(label)
            print(f"  [FAIL] {label}")


class FakeOllama(BaseHTTPRequestHandler):
    """Stands in for a local Ollama server so the model path can be exercised without a real model."""

    def do_GET(self) -> None:  # noqa: N802
        self._send({"models": [{"name": "stub-model"}]})

    def do_POST(self) -> None:  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        answer = {
            "verified": [{"text": "HR recorded the separation date in its ledger.", "refs": ["E1"]},
                         {"text": "The account was disabled on the last working day.", "refs": ["E10"]}],  # cites missing evidence: must be dropped
            "unknown": [{"text": "Nobody has confirmed which device signed in after the separation.", "refs": ["E12"]}],
            "assessment": "The account stayed enabled after separation and a later sign-in is on record [E4, E5].",
            "next_steps": ["Pull the domain controller sign-in events for the date in E5."],
        }
        self._send({"response": json.dumps(answer)})

    def _send(self, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        return


def start_server(port: int, extra: list[str] | None = None) -> tuple[subprocess.Popen, dict[str, str]]:
    proc = subprocess.Popen([sys.executable, "-u", str(ROOT / "run_app.py"), "--demo", "--reset", "--no-browser", "--port", str(port)] + (extra or ["--no-ai"]),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=ROOT)
    links: dict[str, str] = {}
    deadline = time.time() + 30
    while time.time() < deadline and len(links) < 2:
        line = proc.stdout.readline()
        if not line:
            break
        match = re.search(r"(Administrator|Auditor)[^:]*:\s+(http\S+)", line)
        if match:
            links[match.group(1)] = match.group(2)
    if len(links) < 2:
        proc.kill()
        raise SystemExit("Demo server did not start; see run_app.py output.")
    return proc, links


def shot(page: Page, name: str, full: bool = False) -> None:
    SHOTS.mkdir(parents=True, exist_ok=True)
    page.wait_for_timeout(250)
    page.screenshot(path=str(SHOTS / f"{name}.png"), full_page=full)


def go(page: Page, base: str, route: str, wait_for: str) -> None:
    page.goto(f"{base}/#/{route}")
    page.wait_for_selector(wait_for)


def no_sideways_scroll(page: Page) -> bool:
    return page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1 && document.getElementById('main').scrollWidth <= document.getElementById('main').clientWidth + 1")


def capture(browser, links: dict[str, str], base: str) -> None:
    """Refresh docs/screenshots. Runs before the checks change any demo data."""
    desktop = [("overview", "overview", ".attn"), ("work-queue", "queue/1", ".detail-head"), ("identities", "identities", ".people"),
               ("identity-profile", "identities/twhitfield", ".timeline"), ("findings", "findings", ".matrix"), ("finding-detail", "findings/1", ".fd-sec"),
               ("ai-analyst", "analyst/case/1", ".msg.assistant:not(.pending)"), ("reports", "reports", ".paper:not(.loadingframe)"),
               ("investigation", "case/1", ".case-grid"), ("investigation-evidence", "case/1/evidence", "table.evidence"),
               ("investigation-checklist", "case/1/checklist", ".checks"), ("investigation-timeline", "case/1/timeline", ".timeline"),
               ("investigation-tasks", "case/1/tasks", ".rows"), ("settings", "settings", ".protect")]
    page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=2, color_scheme="light")
    page.goto(links["Administrator"])
    page.wait_for_selector(".rail")
    for name, route, selector in desktop:
        go(page, base, route, selector)
        shot(page, name)
    page.close()
    dark = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=2, color_scheme="dark")
    dark.goto(links["Administrator"])
    dark.wait_for_selector(".rail")
    for name, route, selector in (("overview-dark", "overview", ".attn"), ("investigation-dark", "case/1", ".case-grid"), ("ai-analyst-dark", "analyst/case/1", ".msg.assistant:not(.pending)")):
        go(dark, base, route, selector)
        shot(dark, name)
    dark.close()
    for name, size, route, selector in (("overview-phone", (390, 844), "overview", ".attn"), ("investigation-tablet", (820, 1180), "case/1", ".case-grid")):
        small = browser.new_page(viewport={"width": size[0], "height": size[1]}, device_scale_factor=2, color_scheme="light")
        small.goto(links["Administrator"])
        small.wait_for_selector(".topbar")
        go(small, base, route, selector)
        shot(small, name)
        small.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshots", action="store_true")
    args = parser.parse_args()
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    checks = Checks()
    errors: list[str] = []
    proc, links = start_server(port)
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=shutil.which("chromium") or None)
            if args.screenshots:
                print("[*] Refreshing docs/screenshots")
                capture(browser, links, base)
            context = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
            page = context.new_page()
            page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))

            print("[*] Shell and Overview")
            page.goto(links["Administrator"])
            page.wait_for_selector(".attn")
            checks.ok(page.locator(".rail .nav a").count() == 7, "Navigation rail lists the six screens and Settings")
            checks.ok("Synthetic demo data" in page.inner_text(".topbar"), "Synthetic demo tag is always visible")
            page.wait_for_selector(".aipill.ai-off")
            checks.ok("Rule-based answers" in page.inner_text(".aipill"), "AI status says rule-based answers when no model is in use")
            checks.ok("Access still active after employee separation" in page.inner_text(".attn") and page.locator(".sequence li").count() == 4,
                      "Overview leads with the open investigation and its four-step sequence")
            checks.ok(page.inner_text(".score-num") == "20" and "Grade F" in page.inner_text(".posture"), "Posture shows the score and grade")
            checks.ok(page.locator(".sevlegend li").count() == 4 and page.locator(".spark .trace").count() == 1, "Posture shows the severity bar and the score trend")
            checks.ok(page.locator(".priolist li").count() == 5 and "PRV-01" in page.inner_text(".priolist li:first-child"), "Priorities are ranked with PRV-01 first")
            page.click("text=Continue investigation")
            page.wait_for_selector(".case-strip")
            checks.ok("/case/1" in page.url, "Continue investigation opens the workspace")

            print("[*] Search")
            page.keyboard.press("/")
            page.keyboard.type("whit")
            page.wait_for_selector(".results .result")
            checks.ok("Tessa Whitfield" in page.inner_text(".results"), "Search finds a person by part of the name")
            page.keyboard.press("ArrowDown")
            page.keyboard.press("Enter")
            page.wait_for_selector(".profile-grid")
            checks.ok("twhitfield" in page.url, "Keyboard selection opens the profile")

            print("[*] Identities")
            checks.ok("Left the clinic" in page.inner_text(".timeline .tl-marker") and "OFF-2026-014" in page.inner_text(".banner"),
                      "Profile marks the separation on the timeline and links the investigation")
            go(page, base, "identities", "table.people")
            checks.ok(page.locator("table.people tr.rowlink").count() == 14, "Directory lists all 14 synthetic accounts")
            page.click(".seg button:has-text('Left the clinic')")
            checks.ok(page.locator("table.people tr.rowlink").count() == 1 and "Tessa Whitfield" in page.inner_text("table.people"), "Filter narrows to the separated employee")
            page.fill(".searchfield input", "zzzz")
            page.wait_for_selector(".dir .empty")
            checks.ok("No accounts match" in page.inner_text(".dir"), "An empty search explains itself")

            print("[*] Security findings")
            go(page, base, "findings", ".matrix")
            checks.ok(page.locator("table.findings tr.rowlink").count() == 11 and page.locator(".matrix .cell.has").count() == 6, "Findings list and risk matrix are drawn from the scan")
            page.click(".matrix .cell.has[aria-label*='likelihood 5, impact 4']")
            checks.ok(page.locator("table.findings tr.rowlink").count() == 3, "Selecting a matrix cell filters the list")
            page.click("text=Clear filters")
            checks.ok(page.locator("table.findings tr.rowlink").count() == 11, "Clear filters restores the list")
            page.click("table.findings tr.rowlink:first-child")
            page.wait_for_selector(".sheet .fd-sec")
            sheet = page.inner_text(".sheet")
            checks.ok("Why it is rated this way" in sheet and "164.308(a)(4)" in sheet and "never changes the directory" in sheet, "Finding detail shows rating, controls and the manual-fix notice")
            page.keyboard.press("Escape")
            page.wait_for_selector(".sheet", state="detached")
            checks.ok(page.url.endswith("#/findings"), "Escape closes the detail panel")
            go(page, base, "findings/severity/High", ".matrix")
            checks.ok(page.locator("table.findings tr.rowlink").count() == 4, "A severity link from Overview opens the filtered list")

            print("[*] Work queue")
            go(page, base, "queue", ".taskrow")
            checks.ok("Overdue" in page.inner_text(".tasklist .group-title:first-child") and page.locator(".seg button:has-text('Overdue') .n").inner_text() == "2", "Queue groups by due date and counts overdue work")
            page.click(".seg button:has-text('Unassigned')")
            checks.ok(page.locator(".taskrow").count() == 2, "Unassigned view shows two tasks")
            page.click(".seg button:has-text('Active')")
            page.click(".taskrow >> nth=3")
            page.wait_for_selector(".detail-head h2")
            title = page.inner_text(".detail-head h2")
            checks.ok(bool(title) and page.locator(".taskrow[aria-current]").count() == 1, "Selecting a task opens it beside the list")
            page.click(".detail .seg button:has-text('Waiting')")
            page.wait_for_selector(".taskrow[aria-current]:has-text('Waiting')")
            checks.ok("Waiting" in page.inner_text(".taskrow[aria-current]"), "Status change is saved and shown in the list")
            before = page.locator(".notes li").count()
            page.fill(".noteform textarea", "Synthetic note from the browser test")
            page.click(".noteform button")
            page.wait_for_selector(f".notes li >> nth={before}")
            checks.ok(True, "A note can be added to a task")
            page.click("text=New task")
            page.wait_for_selector(".sheet form")
            page.click(".sheet button[type=submit]")
            checks.ok("short title" in page.inner_text(".sheet"), "New task form explains a missing title")
            page.fill(".sheet input[name=title]", "Browser test task")
            page.click(".sheet button[type=submit]")
            page.wait_for_selector(".detail-head h2:has-text('Browser test task')")
            checks.ok(page.locator(".taskrow:has-text('Browser test task')").count() == 1, "A new task is created, listed and selected")

            print("[*] Offboarding investigation")
            go(page, base, "case/1", ".case-grid")
            checks.ok("2 of 8 verified" in page.inner_text(".case-strip") and page.locator(".tabs a").count() == 5, "Workspace header shows progress and five tabs")
            summary = page.inner_text(".tabpanel")
            checks.ok("2 conflicts in the evidence" in summary and "6 required verifications are outstanding" in summary, "Summary states what is blocking closure")
            page.click("text=Summarize the evidence")
            page.wait_for_selector(".brief .brief-text")
            checks.ok("No AI model was used" in page.inner_text(".brief"), "The in-case summary is labelled as rule-based")
            page.click(".brief .cite >> nth=0")
            page.wait_for_selector("table.evidence tr.hit")
            checks.ok("/case/1/evidence" in page.url, "A citation jumps to the evidence row")
            checks.ok(page.locator("table.evidence tbody tr:not(.grouprow)").count() == 15, "Evidence tab lists all 15 items")
            page.click(".seg button:has-text('Conflicting')")
            checks.ok(page.locator("table.evidence tbody tr:not(.grouprow)").count() == 2, "Evidence can be filtered to conflicts")
            page.click(".tabs a[data-tab=checklist]")
            page.wait_for_selector(".checks")
            page.click("#check-C2 > button")
            page.click("#check-C2 .seg button:has-text('Verified')")
            page.click("#check-C2 button[type=submit]")
            page.wait_for_selector("#check-C2 .err:not(:empty)")
            checks.ok("based on" in page.inner_text("#check-C2 .checkform"), "Verified without a basis is refused with a clear message")
            page.fill("#check-C2 textarea", "Email from the clinic manager, on file (synthetic)")
            page.click("#check-C2 button[type=submit]")
            page.wait_for_selector(".case-strip:has-text('3 of 8 verified')")
            checks.ok("Verified" in page.inner_text("#check-C2 .check-state"), "Recording a verification updates the checklist and the header")
            page.click(".tabs a[data-tab=timeline]")
            page.wait_for_selector(".timeline")
            checks.ok("Left the clinic" in page.inner_text(".tl-marker") and page.locator(".tl-item").count() == 11, "Timeline shows 11 events and the separation marker")
            page.click(".tabs a[data-tab=tasks]")
            page.wait_for_selector(".tab-tasks .rows")
            checks.ok(page.locator(".tab-tasks .rows li").count() == 5, "Tasks tab lists the investigation's tasks")
            with page.expect_download() as info:
                page.click("text=Download report")
            download = info.value
            checks.ok(download.suggested_filename == "OFF-2026-014-report.pdf" and Path(download.path()).read_bytes().startswith(b"%PDF-"), "Case report downloads as a PDF")

            print("[*] AI Analyst")
            go(page, base, "analyst/case/1", ".msg.assistant.from-rules")
            first = page.inner_text(".msg.assistant")
            checks.ok("Rule-based answer. No AI model was used." in first and page.locator(".msg.assistant .cite").count() >= 4, "Opening briefing is labelled rule-based and cites evidence")
            page.click(".msg.assistant .pt .cite >> nth=0")
            page.wait_for_selector(".evlist li.hit")
            checks.ok(page.locator(".evlist li.hit .cite").inner_text() == "E4", "A citation highlights its evidence in the side panel")
            page.click(".suggest button:has-text('What should happen next?')")
            page.wait_for_selector(".points.steps")
            checks.ok(page.locator(".msg.user").count() == 1 and page.locator(".points.steps .pt").count() >= 5, "A suggested question returns numbered next steps")
            page.fill(".composer textarea", "What is still not confirmed?")
            page.keyboard.press("Enter")
            page.wait_for_selector(".msg.assistant:not(.pending) >> nth=2")
            checks.ok("No AI model wrote this answer" in page.inner_text(".msg.assistant:not(.pending) >> nth=2"), "A typed question is answered by rules and says so")
            page.click(".ev-toggle")
            checks.ok(not page.is_visible(".an-evidence"), "Evidence panel collapses")
            page.click(".ctx-group a:has-text('Security posture')")
            page.wait_for_selector(".an-title h2:has-text('Overall security posture')")
            checks.ok(page.locator(".msg.user").count() == 0, "Changing the subject starts a new conversation")

            print("[*] Reports")
            go(page, base, "reports", ".paper:not(.loadingframe)")
            frame = page.frame_locator(".paper iframe")
            checks.ok("Identity security summary" in frame.locator("h1").inner_text() and not frame.locator(".printbar").is_visible(), "Summary report previews inside the page without the print bar")
            page.click(".rep-list a:has-text('Findings register')")
            page.wait_for_selector(".sheetprev table")
            checks.ok(page.locator(".sheetprev tbody tr").count() == 8 and "14 columns" in page.inner_text(".sheetprev"), "Spreadsheet preview shows sample rows and the file size")
            with page.expect_download() as info:
                page.click(".rep-actions .dl")
            checks.ok(info.value.suggested_filename == "findings-register.csv", "Findings register downloads as CSV")
            page.wait_for_selector(".dl.done")
            checks.ok("Downloaded" in page.inner_text(".dl.done"), "Download button confirms success")

            print("[*] Settings and themes")
            go(page, base, "settings", ".protect")
            text = page.inner_text(".set-content")
            checks.ok(page.locator(".protect li").count() == 6 and "Turned off" in text and "synthetic demo" in text.lower(), "Settings shows protections, AI status and the data source")
            checks.ok("Updated a verification" in page.inner_text("#set-activity") and "Downloaded a report" in page.inner_text("#set-activity"), "Activity log records the changes made in this run")
            page.click("#set-appearance .seg button:has-text('Dark')")
            checks.ok(page.evaluate("document.documentElement.getAttribute('data-theme')") == "dark", "Dark theme applies")
            page.reload()
            page.wait_for_selector(".protect")
            checks.ok(page.evaluate("document.documentElement.getAttribute('data-theme')") == "dark" and page.evaluate("getComputedStyle(document.body).backgroundColor") != "rgb(241, 243, 245)", "Theme choice survives a reload")
            page.click("#set-appearance .seg button:has-text('Light')")
            checks.ok(page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--surface').trim()") == "#ffffff", "Light theme restores light surfaces")
            page.click(".account")
            checks.ok(page.evaluate("""() => {const r=document.querySelector('.menu').getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth && r.top >= 0 && r.bottom <= innerHeight;}"""), "Account menu fits fully inside the desktop viewport")
            checks.ok(page.evaluate("""() => {const a=document.querySelector('.account .avatar'); const r=a.getBoundingClientRect(); return Math.abs(r.width-30)<1 && Math.abs(r.height-30)<1 && getComputedStyle(a).paddingLeft==='0px';}"""), "Branded account avatar keeps its intended size")
            checks.ok(page.locator(".menu .seg button[data-value='light']").get_attribute("aria-pressed") == "true", "Theme selector in the account menu follows Settings")
            page.click(".menu .seg button[data-value='dark']")
            checks.ok(page.locator("#set-appearance .seg button[data-value='dark']").get_attribute("aria-pressed") == "true", "Settings theme selector follows account menu")
            page.click(".menu .seg button[data-value='system']")
            page.emulate_media(color_scheme="dark")
            checks.ok(page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--surface').trim()") == "#131a1f", "System theme follows a dark OS preference")
            page.emulate_media(color_scheme="light")
            checks.ok(page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--surface').trim()") == "#ffffff", "System theme follows a light OS preference")
            page.click("text=Reload the demo scan >> nth=-1")
            page.wait_for_selector(".toast:has-text('Imported')")
            checks.ok(True, "Demo scan can be reloaded by an administrator")

            print("[*] Phone and tablet")
            page.set_viewport_size({"width": 390, "height": 844})
            go(page, base, "overview", ".attn")
            page.wait_for_timeout(500)
            checks.ok(not page.locator(".rail").is_visible() or page.evaluate("document.querySelector('.rail').getBoundingClientRect().right <= 0"), "Navigation is off-canvas on a phone")
            page.click(".railbtn")
            page.wait_for_timeout(300)
            checks.ok(page.evaluate("document.querySelector('.rail').getBoundingClientRect().left >= 0"), "Menu button opens the navigation")
            page.click(".rail a[href='#/findings']")
            page.wait_for_selector(".matrix")
            checks.ok(no_sideways_scroll(page), "Findings fits a phone without sideways scrolling")
            for route, selector in (("overview", ".attn"), ("case/1", ".case-grid"), ("case/1/evidence", "table.evidence"), ("queue", ".taskrow"), ("identities", "table.people"), ("settings", ".protect")):
                go(page, base, route, selector)
                checks.ok(no_sideways_scroll(page), f"{route} fits a phone without sideways scrolling")
            page.set_viewport_size({"width": 820, "height": 1180})
            for route, selector in (("overview", ".attn"), ("case/1/checklist", ".checks"), ("analyst", ".msg.assistant")):
                go(page, base, route, selector)
                checks.ok(no_sideways_scroll(page), f"{route} fits a tablet without sideways scrolling")
            page.set_viewport_size({"width": 1440, "height": 900})

            print("[*] Sign out")
            go(page, base, "overview", ".attn")
            page.click(".account")
            page.click("#sign-out")
            page.wait_for_selector("#demo-help:not(.hidden)")
            checks.ok("/login" in page.url, "Sign out returns to the sign-in page, which explains demo mode")

            print("[*] Auditor role")
            auditor = browser.new_context(viewport={"width": 1440, "height": 900}).new_page()
            auditor.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
            auditor.goto(links["Auditor"])
            auditor.wait_for_selector(".attn")
            checks.ok("Read-only" in auditor.inner_text(".topbar"), "Auditor sees a read-only tag")
            go(auditor, base, "queue/1", ".detail-head")
            checks.ok(auditor.locator("text=New task").count() == 0 and auditor.locator(".detail select:not([disabled])").count() == 0, "Auditor sees no editing controls in the queue")
            go(auditor, base, "case/1/checklist", ".checks")
            checks.ok(auditor.locator(".check > button").count() == 0, "Auditor cannot record verifications")
            go(auditor, base, "settings", ".protect")
            checks.ok("visible to administrators" in auditor.inner_text("#set-activity"), "Activity log is hidden from the auditor")
            status = auditor.evaluate("fetch('/api/tasks',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':'x'},body:'{\"title\":\"x\"}'}).then(r=>r.status)")
            checks.ok(status == 403, "Auditor cannot create tasks through the API")
            browser.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()

    print("[*] Local model path (simulated Ollama server, synthetic answer)")
    fake = HTTPServer(("127.0.0.1", 0), FakeOllama)
    threading.Thread(target=fake.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as tmp:
        config = json.loads((ROOT / "config" / "sentinel.config.json").read_text(encoding="utf-8-sig"))
        config["LocalAI"].update(Enabled=True, Model="stub-model", TimeoutSeconds=10,
                                 OllamaEndpoint=f"http://127.0.0.1:{fake.server_address[1]}/api/generate")
        config_path = Path(tmp) / "sentinel.config.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        port2 = free_port()
        proc2, links2 = start_server(port2, ["--config", str(config_path)])
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(executable_path=shutil.which("chromium") or None)
                page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=2 if args.screenshots else 1)
                page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
                page.goto(links2["Administrator"])
                page.wait_for_selector(".aipill.ai-ready")
                checks.ok("Local AI ready" in page.inner_text(".aipill"), "Navigation shows the local model as ready")
                page.goto(f"http://127.0.0.1:{port2}/#/analyst/case/1")
                page.wait_for_selector(".msg.assistant.from-rules")
                checks.ok("stub-model" in page.inner_text(".composer-note"), "Composer offers the local model by name")
                page.click(".suggest button:has-text('What do we know for certain?')")
                page.wait_for_selector(".msg.assistant.from-model")
                answer = page.inner_text(".msg.assistant.from-model")
                checks.ok("AI response from stub-model" in answer, "Model answers are labelled as AI responses with the model name")
                checks.ok("HR recorded the separation date" in answer and "disabled on the last working day" not in answer, "Model statement citing missing evidence is removed")
                checks.ok("removed because the evidence did not support them" in answer, "Removed statements are disclosed")
                if args.screenshots:
                    shot(page, "ai-analyst-local-model")
                browser.close()
        finally:
            proc2.terminate()
            try:
                proc2.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc2.kill()
            fake.shutdown()
            fake.server_close()

    unexpected = [e for e in errors if "401" not in e and "Unauthorized" not in e and "422" not in e and "403" not in e]
    checks.ok(not unexpected, "No browser console errors" + (f": {unexpected}" if unexpected else ""))
    print(f"\n{checks.passed} passed, {len(checks.failed)} failed")
    return 1 if checks.failed else 0


if __name__ == "__main__":
    sys.exit(main())
