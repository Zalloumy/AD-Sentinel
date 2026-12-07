"""Automated tests for the Python application. Standard library only; synthetic data only.

Run from the project root:  python -m unittest discover -s tests -v
Network use is limited to loopback: an in-process application server and a stub that
imitates a local Ollama endpoint. Nothing contacts Active Directory or the internet.
"""
from __future__ import annotations

import copy
import datetime
import http.client
import json
import secrets
import time
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from app import ai_analyst, demo_data, ingest, reports, schemas  # noqa: E402
from app.db import Store  # noqa: E402
from app.pdf_writer import SimplePdf  # noqa: E402
from app.server import AppServer, build_context  # noqa: E402
from portal.sentinel_portal import CredentialStore  # noqa: E402


def demo_store(tmp: str) -> Store:
    store = Store(Path(tmp) / "test.sqlite")
    demo_data.seed(store)
    return store


class IngestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = demo_data.build_sample_assessment()

    def test_sample_scan_scores_from_findings(self) -> None:
        result = ingest.normalize_assessment(self.doc)
        self.assertEqual(result["scan"]["coverage"], "Complete")
        self.assertEqual((result["scan"]["score"], result["scan"]["grade"]), (20, "F"))
        self.assertEqual(len(result["findings"]), 11)
        self.assertEqual(len(result["identities"]), len(demo_data.PEOPLE))

    def test_failed_module_never_gets_a_grade(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["Assessment"]["Findings"] = []
        doc["Assessment"]["LegacyScore"], doc["Assessment"]["LegacyGrade"] = 100, "A"
        doc["Assessment"]["ModuleStatus"]["C"]["Status"] = "Failed"
        doc["Assessment"]["ModuleStatus"]["C"]["Detail"] = "property not found"
        result = ingest.normalize_assessment(doc)
        self.assertEqual(result["scan"]["grade"], "INCOMPLETE")
        self.assertIsNone(result["scan"]["score"])
        self.assertTrue(any("withheld" in w for w in result["warnings"]))

    def test_empty_scan_is_incomplete(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["Assessment"].update(Findings=[], IdentityInventory=[], TotalUsers=0)
        self.assertEqual(ingest.normalize_assessment(doc)["scan"]["grade"], "INCOMPLETE")

    def test_skipped_module_is_partial_not_complete(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["Assessment"]["ModuleStatus"]["E"]["Status"] = "Skipped"
        self.assertEqual(ingest.normalize_assessment(doc)["scan"]["coverage"], "Partial")

    def test_missing_risk_fields_are_filled_and_flagged(self) -> None:
        doc = copy.deepcopy(self.doc)
        for key in ("Likelihood", "Impact", "RiskScore", "RiskScoreText", "STRIDE", "CIA"):
            doc["Assessment"]["Findings"][0].pop(key)
        finding = ingest.normalize_assessment(doc)["findings"][0]
        self.assertTrue(finding["risk_estimated"])
        self.assertEqual(finding["risk_score"], 20)  # PRV-01 catalog baseline 4 x 5
        self.assertTrue(finding["stride"] and finding["cia"])

    def test_unknown_finding_type_is_not_given_invented_risk(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["Assessment"]["Findings"].append({"FindingID": "ZZZ-99", "TargetIdentity": "someone"})
        finding = ingest.normalize_assessment(doc)["findings"][-1]
        self.assertIsNone(finding["risk_score"])
        self.assertFalse(finding["risk_estimated"])

    def test_backup_gate_fails_closed(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["BackupSafetyGate"] = {"Allowed": "true", "Status": "PERMITTED"}
        self.assertFalse(ingest.normalize_assessment(doc)["scan"]["backup_gate"]["allowed"])
        doc.pop("BackupSafetyGate")
        self.assertFalse(ingest.normalize_assessment(doc)["scan"]["backup_gate"]["allowed"])

    def test_rejects_malformed_documents(self) -> None:
        for bad in ([], {}, {"Assessment": {"Findings": "x", "Timestamp": "t"}}, {"Assessment": {"Findings": [{}], "Timestamp": "t"}}):
            with self.assertRaises(ingest.IngestError):
                ingest.normalize_assessment(bad)

    def test_catalog_matches_powershell_module(self) -> None:
        run = subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "export_catalog.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)


class SchemaTests(unittest.TestCase):
    def test_rejects_unknown_fields_and_bad_values(self) -> None:
        with self.assertRaises(schemas.ValidationError) as caught:
            schemas.validate({"title": "  ", "priority": "Whenever", "admin": True, "due_date": "tomorrow"}, schemas.TASK_CREATE)
        self.assertEqual(set(caught.exception.errors), {"title", "priority", "admin", "due_date"})

    def test_partial_update_needs_a_change(self) -> None:
        with self.assertRaises(schemas.ValidationError):
            schemas.validate({}, schemas.TASK_UPDATE, partial=True)
        self.assertEqual(schemas.validate({"assignee": None}, schemas.TASK_UPDATE, partial=True), {"assignee": None})


class StoreTests(unittest.TestCase):
    def test_reimport_keeps_status_set_by_people(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = demo_store(tmp)
            finding = store.list_findings(target="amartinez")[0]
            store.update_finding_status(finding["id"], "Accepted risk", "test")
            store.save_scan(ingest.normalize_assessment(demo_data.build_sample_assessment()), "re-import")
            self.assertEqual(store.get_finding(finding["id"])["status"], "Accepted risk")

    def test_resolved_findings_drop_out_when_scan_no_longer_reports_them(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = demo_store(tmp)
            doc = demo_data.build_sample_assessment()
            doc["Assessment"]["Findings"] = doc["Assessment"]["Findings"][:3]
            store.save_scan(ingest.normalize_assessment(doc), "re-import")
            self.assertEqual(len(store.list_findings()), 3)

    def test_case_alerts_come_from_evidence_and_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = demo_store(tmp).get_case(1)
            self.assertEqual(sum(a["level"] == "critical" for a in case["alerts"]), 2)
            self.assertEqual(sum(a["level"] == "warning" for a in case["alerts"]), 6)

    def test_search_treats_wildcards_as_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(demo_store(tmp).search("%%")["identities"], [])


class OllamaStub(BaseHTTPRequestHandler):
    """Imitates the two Ollama endpoints AD-Sentinel uses. Synthetic, loopback only."""
    answer: dict = {}
    delay = 0.0
    models = ["stub"]

    def do_GET(self) -> None:  # noqa: N802 - /api/tags
        body = json.dumps({"models": [{"name": m} for m in type(self).models]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 - /api/generate
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        time.sleep(type(self).delay)
        body = json.dumps({"response": json.dumps(type(self).answer)}).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the client gave up first, which is what the timeout test expects

    def log_message(self, *args) -> None:
        return


class AnalystTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = demo_store(self.tmp.name)
        self.stub = HTTPServer(("127.0.0.1", 0), OllamaStub)
        threading.Thread(target=self.stub.serve_forever, daemon=True).start()
        self.cfg = {"Enabled": True, "Model": "stub", "TimeoutSeconds": 5,
                    "OllamaEndpoint": f"http://127.0.0.1:{self.stub.server_address[1]}/api/generate"}

    def tearDown(self) -> None:
        OllamaStub.delay, OllamaStub.models = 0.0, ["stub"]
        self.stub.shutdown()
        self.stub.server_close()
        self.tmp.cleanup()

    def test_rules_brief_separates_verified_from_unknown(self) -> None:
        brief = ai_analyst.explain(self.store, {"Enabled": False}, "case", "1")
        states = {e["ref"]: e["state"] for e in brief["evidence"]}
        self.assertEqual(brief["source"], "rules")
        self.assertTrue(all(states[r] in ai_analyst.CONFIRMED_STATES for item in brief["verified"] for r in item["refs"]))
        self.assertTrue(all(states[r] in ai_analyst.OPEN_STATES for item in brief["unknown"] for r in item["refs"]))
        self.assertIn("E10", {r for item in brief["unknown"] for r in item["refs"]})

    def test_every_subject_type_produces_a_brief(self) -> None:
        for kind, sid in (("posture", None), ("finding", "1"), ("identity", "twhitfield")):
            self.assertTrue(ai_analyst.explain(self.store, {"Enabled": False}, kind, sid)["verified"])
        with self.assertRaises(ai_analyst.AnalystError):
            ai_analyst.explain(self.store, {"Enabled": False}, "case", "999")

    def test_model_statements_without_valid_evidence_are_dropped(self) -> None:
        OllamaStub.answer = {
            "verified": [
                {"text": "HR recorded the separation date.", "refs": ["E1"]},
                {"text": "The EMR account was closed.", "refs": ["E10"]},           # E10 is 'missing', not verified
                {"text": "The attacker used account jsmith.", "refs": ["E99"]},     # unknown reference
                {"text": "PRV-99 shows domain compromise.", "refs": ["E1"]},        # invented finding id
                {"text": "No citation at all.", "refs": []},
            ],
            "unknown": [{"text": "Badge deactivation is not confirmed.", "refs": ["C7"]}],
            "assessment": "The clinic is HIPAA compliant.",
            "next_steps": ["Confirm the badge record.", "Close finding ABC-12."],
        }
        brief = ai_analyst.explain(self.store, self.cfg, "case", "1")
        self.assertEqual(brief["source"], "local_model")
        self.assertEqual(brief["model"], "stub")
        self.assertIsNone(brief["fallback_reason"])
        self.assertEqual([v["text"] for v in brief["verified"]], ["HR recorded the separation date."])
        self.assertNotIn("HIPAA compliant", brief["assessment"])
        self.assertEqual(brief["next_steps"], ["Confirm the badge record."])
        self.assertIn("E10", {r for item in brief["unknown"] for r in item["refs"]})  # open items are added back
        self.assertTrue(any("removed" in n for n in brief["notes"]))

    def test_unusable_model_answer_falls_back_to_rules(self) -> None:
        OllamaStub.answer = {"verified": [{"text": "Made up.", "refs": ["X1"]}], "unknown": [], "assessment": "", "next_steps": []}
        brief = ai_analyst.explain(self.store, self.cfg, "case", "1")
        self.assertEqual(brief["source"], "rules")
        self.assertIsNone(brief["model"])
        self.assertIn("no statement", brief["fallback_reason"])
        self.assertIn("no AI model", brief["source_label"])

    def test_remote_endpoint_is_refused(self) -> None:
        cfg = dict(self.cfg, OllamaEndpoint="http://example.com/api/generate")
        brief = ai_analyst.explain(self.store, cfg, "posture")
        self.assertEqual(brief["source"], "rules")
        self.assertIn("not on this machine", brief["fallback_reason"])

    def test_slow_model_times_out_to_rules(self) -> None:
        OllamaStub.delay = 2.5
        OllamaStub.answer = {"verified": [{"text": "HR recorded the separation date.", "refs": ["E1"]}], "unknown": [], "assessment": "x", "next_steps": []}
        brief = ai_analyst.explain(self.store, dict(self.cfg, TimeoutSeconds=1), "case", "1")
        self.assertEqual(brief["source"], "rules")
        self.assertIn("within 1 seconds", brief["fallback_reason"])

    def test_model_not_running_is_reported_plainly(self) -> None:
        # Windows retries a refused connection for about 2 seconds, so allow more than that.
        cfg = dict(self.cfg, OllamaEndpoint="http://127.0.0.1:9/api/generate", TimeoutSeconds=10)
        brief = ai_analyst.explain(self.store, cfg, "posture")
        self.assertEqual((brief["source"], brief["fallback_reason"]), ("rules", "Ollama is not running on this computer."))

    def test_statements_naming_unrelated_accounts_are_dropped(self) -> None:
        OllamaStub.answer = {
            "verified": [{"text": "HR recorded the separation date.", "refs": ["E1"]},
                         {"text": "amartinez also signed in after the separation.", "refs": ["E5"]}],  # real account, not in this case
            "unknown": [], "assessment": "Tessa Whitfield's account is still enabled.", "next_steps": [],
        }
        brief = ai_analyst.explain(self.store, self.cfg, "case", "1")
        self.assertEqual([v["text"] for v in brief["verified"]], ["HR recorded the separation date."])

    def test_rule_based_summary_never_claims_a_model(self) -> None:
        brief = ai_analyst.explain(self.store, {"Enabled": False}, "case", "1", use_model=False)
        self.assertEqual((brief["source"], brief["model"], brief["model_requested"]), ("rules", None, False))
        self.assertIsNone(brief["fallback_reason"])


    def test_focused_answers_are_cut_from_the_same_evidence(self) -> None:
        off = {"Enabled": False}
        refs = {i["ref"] for i in ai_analyst.pack_for_case(self.store, 1)["items"]}
        for focus in ai_analyst.FOCUS_CHOICES:
            result = ai_analyst.explain(self.store, off, "case", "1", focus=focus)
            answer = result["answer"]
            self.assertEqual(answer["focus"], focus)
            self.assertEqual(result["source"], "rules")
            self.assertTrue(answer["headline"])
            for point in answer["points"]:
                self.assertTrue(set(point["refs"]) <= refs, point)
        summary = ai_analyst.explain(self.store, off, "case", "1", focus="summary")["answer"]
        self.assertLessEqual(len(summary["points"]), 4)
        self.assertEqual(summary["points"][0]["refs"], ["E4"])  # conflicting evidence is listed first
        self.assertEqual(summary["more_open"], summary["counts"]["unknown"] - len(summary["points"]))
        self.assertEqual(len(ai_analyst.explain(self.store, off, "posture")["suggested"]), 4)

    def test_typed_questions_are_routed_by_rules_and_labelled_honestly(self) -> None:
        self.assertEqual(ai_analyst.route_question("What is still not confirmed?"), "unknown")
        self.assertEqual(ai_analyst.route_question("What do we know for certain?"), "verified")
        self.assertEqual(ai_analyst.route_question("What should we do next?"), "next_steps")
        self.assertEqual(ai_analyst.route_question("Why does this matter?"), "risk")
        self.assertIsNone(ai_analyst.route_question("Tell me about lunch"))
        routed = ai_analyst.explain(self.store, {"Enabled": False}, "case", "1", question="What is still not confirmed?")
        self.assertEqual((routed["source"], routed["answer"]["focus"]), ("rules", "unknown"))
        self.assertTrue(any("No AI model" in note for note in routed["notes"]))
        other = ai_analyst.explain(self.store, {"Enabled": False}, "case", "1", question="Tell me about lunch")
        self.assertEqual(other["answer"]["focus"], "summary")
        self.assertTrue(any("standard summary" in note for note in other["notes"]))

    def test_model_answers_also_get_a_focused_answer_from_validated_statements(self) -> None:
        result = ai_analyst.explain(self.store, self.cfg, "case", "1", focus="verified")
        if result["source"] == "local_model":
            self.assertEqual(result["answer"]["points"], result["verified"])
        else:  # the stub answer did not validate; the fallback must say so and still answer
            self.assertTrue(result["fallback_reason"])
            self.assertEqual(result["answer"]["focus"], "verified")


class ReportTests(unittest.TestCase):
    def test_pdf_reports_are_valid_and_labelled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = demo_store(tmp)
            for body in (reports.case_report_pdf(store, 1), reports.executive_pdf(store)):
                self.assertTrue(body.startswith(b"%PDF-1.4") and body.rstrip().endswith(b"%%EOF"))
                self.assertIn(b"SYNTHETIC DEMONSTRATION DATA", body)
            self.assertIsNone(reports.case_report_pdf(store, 999))
            self.assertIn(b"OFF-2026-014", reports.case_report_html(store, 1))

    def test_pdf_wraps_and_paginates(self) -> None:
        pdf = SimplePdf("t")
        for _ in range(120):
            pdf.text("word " * 60)
        self.assertGreater(len(pdf.pages), 3)
        self.assertTrue(all(len(line) < 140 for line in pdf.wrap("x" * 500, 10, 400)))

    def test_csv_cells_cannot_become_formulas(self) -> None:
        self.assertEqual(reports.csv_safe("=HYPERLINK(1)"), "'=HYPERLINK(1)")
        self.assertEqual(reports.csv_safe("@cmd"), "'@cmd")
        self.assertEqual(reports.csv_safe("normal"), "normal")


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.ctx = build_context(ROOT, demo=True, port=0, db_path=Path(cls.tmp.name) / "api.sqlite", ai_enabled=False)
        # Throw-away passwords generated for this test run only.
        cls.admin_pass, cls.auditor_pass = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
        cls.ctx.credentials = CredentialStore.from_sources(env={"SENTINEL_ADMIN_PASS": cls.admin_pass, "SENTINEL_AUDITOR_PASS": cls.auditor_pass})
        cls.server = AppServer(cls.ctx)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        tokens = {role: token for token, (_, role) in cls.ctx.demo_tokens.items()}
        cls.admin = cls.sign_in(tokens["Admin"])
        cls.auditor = cls.sign_in(tokens["Auditor"])

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    @classmethod
    def call(cls, method: str, path: str, session: dict | None = None, body=None, headers: dict | None = None, csrf: bool = True):
        conn = http.client.HTTPConnection("127.0.0.1", cls.ctx.port, timeout=10)
        send = dict(headers or {})
        if session:
            send["Cookie"] = session["cookie"]
            if csrf and method != "GET":
                send["X-CSRF-Token"] = session["csrf"]
        payload = None
        if body is not None:
            payload = body if isinstance(body, bytes) else json.dumps(body).encode()
            send.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=send)
        response = conn.getresponse()
        raw = response.read()
        conn.close()
        return response.status, dict((k.lower(), v) for k, v in response.getheaders()), raw

    @classmethod
    def sign_in(cls, token: str) -> dict:
        status, headers, _ = cls.call("GET", f"/demo-login?token={token}")
        assert status == 303, status
        session = {"cookie": headers["set-cookie"].split(";")[0]}
        session["csrf"] = json.loads(cls.call("GET", "/api/session", session)[2])["csrf"]
        return session

    def json(self, *args, **kwargs):
        status, _, raw = self.call(*args, **kwargs)
        return status, json.loads(raw)

    def test_pages_need_a_session(self) -> None:
        self.assertEqual(self.call("GET", "/")[0], 303)
        self.assertEqual(self.call("GET", "/api/overview")[0], 401)
        self.assertEqual(self.call("GET", "/demo-login?token=wrong")[0], 403)
        self.assertEqual(self.call("GET", "/login")[0], 200)

    def test_security_headers_and_host_check(self) -> None:
        status, headers, _ = self.call("GET", "/api/overview", self.admin)
        self.assertEqual(status, 200)
        self.assertIn("default-src 'none'", headers["content-security-policy"])
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(self.call("GET", "/api/overview", self.admin, headers={"Host": "evil.example"})[0], 400)

    def test_system_status_is_read_only_and_holds_no_secrets(self) -> None:
        status, data = self.json("GET", "/api/system", self.auditor)
        self.assertEqual(status, 200)
        self.assertEqual(data["version"], "3.0.0")
        self.assertTrue(data["demo"])
        self.assertTrue(data["address"].startswith("127.0.0.1:"))
        self.assertGreaterEqual(len(data["protections"]), 5)
        text = json.dumps(data)
        for secret in (self.admin["csrf"], self.admin_pass, *self.ctx.demo_tokens):
            self.assertNotIn(secret, text)
        self.assertNotIn("sqlite", text.replace("SQLite database", "").lower())  # no file path
        self.assertEqual(self.call("GET", "/api/system")[0], 401)
        self.assertEqual(self.call("POST", "/api/system", self.admin, body={})[0], 405)

    def test_only_report_print_views_may_be_framed_and_only_by_this_application(self) -> None:
        for path in ("/reports/executive", "/reports/case/1"):
            status, headers, _ = self.call("GET", path, self.auditor)
            self.assertEqual(status, 200, path)
            self.assertEqual(headers["x-frame-options"], "SAMEORIGIN", path)
            self.assertIn("frame-ancestors 'self'", headers["content-security-policy"], path)
            self.assertIn("default-src 'none'", headers["content-security-policy"], path)
        for path, session in (("/", self.admin), ("/login", None), ("/api/session", self.admin), ("/static/app.css", None),
                              ("/reports/executive.pdf", self.admin), ("/reports/findings.csv", self.admin)):
            status, headers, _ = self.call("GET", path, session)
            self.assertEqual(status, 200, path)
            self.assertEqual(headers["x-frame-options"], "DENY", path)
            self.assertIn("frame-ancestors 'none'", headers["content-security-policy"], path)

    def test_explain_accepts_a_focus_and_rejects_unknown_values(self) -> None:
        status, data = self.json("POST", "/api/ai/explain", self.auditor, {"subject_type": "case", "subject_id": "1", "focus": "unknown"})
        self.assertEqual(status, 200)
        self.assertEqual(data["answer"]["focus"], "unknown")
        self.assertEqual(data["source"], "rules")
        self.assertTrue(all(point["refs"] for point in data["answer"]["points"]))
        status, data = self.json("POST", "/api/ai/explain", self.auditor, {"subject_type": "case", "subject_id": "1", "focus": "everything"})
        self.assertEqual(status, 422)
        self.assertIn("focus", data["fields"])

    def test_static_files_cannot_escape_their_folder(self) -> None:
        self.assertEqual(self.call("GET", "/static/app.css")[0], 200)
        for path in ("/static/../server.py", "/static/%2e%2e/server.py", "/static/js/../../db.py", "/static/nope.js"):
            self.assertIn(self.call("GET", path)[0], (400, 404), path)

    def test_read_endpoints(self) -> None:
        for path in ("/api/overview", "/api/findings?severity=High", "/api/identities?flag=separated", "/api/tasks?status=active&overdue=1",
                     "/api/cases", "/api/cases/1", "/api/identities/twhitfield", "/api/findings/1", "/api/search?q=whit"):
            self.assertEqual(self.call("GET", path, self.auditor)[0], 200, path)
        self.assertEqual(self.json("GET", "/api/identities?flag=separated", self.auditor)[1]["items"][0]["sam"], "twhitfield")
        self.assertEqual(self.call("GET", "/api/cases/999", self.auditor)[0], 404)

    def test_auditor_is_read_only_and_admin_log_is_private(self) -> None:
        self.assertEqual(self.call("POST", "/api/tasks", self.auditor, {"title": "x"})[0], 403)
        self.assertEqual(self.call("PATCH", "/api/findings/1", self.auditor, {"status": "Resolved"})[0], 403)
        self.assertEqual(self.call("GET", "/api/audit", self.auditor)[0], 403)
        self.assertEqual(self.call("POST", "/api/ai/explain", self.auditor, {"subject_type": "posture"})[0], 200)

    def test_changes_need_csrf_token_and_json(self) -> None:
        self.assertEqual(self.call("POST", "/api/tasks", self.admin, {"title": "x"}, csrf=False)[0], 403)
        self.assertEqual(self.call("POST", "/api/tasks", self.admin, b"title=x", headers={"Content-Type": "application/x-www-form-urlencoded"})[0], 415)
        self.assertEqual(self.call("DELETE", "/api/tasks/1", self.admin)[0], 405)

    def test_task_lifecycle(self) -> None:
        status, data = self.json("POST", "/api/tasks", self.admin, {"title": "Check <script>alert(1)</script>", "priority": "High", "case_id": 1})
        self.assertEqual(status, 201)
        task_id = data["id"]
        self.assertEqual(self.json("POST", "/api/tasks", self.admin, {"title": "x", "case_id": 999})[0], 422)
        status, data = self.json("PATCH", f"/api/tasks/{task_id}", self.admin, {"status": "Done", "assignee": None})
        self.assertEqual((status, data["status"]), (200, "Done"))
        self.assertEqual(self.json("PATCH", f"/api/tasks/{task_id}", self.admin, {"status": "Finished"})[0], 422)
        self.assertEqual(self.json("POST", f"/api/tasks/{task_id}/comments", self.admin, {"body": "note"})[1]["comments"][0]["body"], "note")
        actions = [a["action"] for a in self.json("GET", "/api/audit", self.admin)[1]["items"]]
        self.assertIn("TASK_CREATED", actions)

    def test_verification_needs_a_basis(self) -> None:
        status, data = self.json("PATCH", "/api/cases/1/checks/7", self.admin, {"state": "verified"})
        self.assertEqual(status, 422)
        self.assertIn("note", data["fields"])
        status, data = self.json("PATCH", "/api/cases/1/checks/7", self.admin, {"state": "verified", "note": "Deactivation record received"})
        self.assertEqual(status, 200)
        self.assertEqual(next(c for c in data["checks"] if c["id"] == 7)["state"], "verified")

    def test_reports_download(self) -> None:
        status, headers, body = self.call("GET", "/reports/case/1.pdf", self.auditor)
        self.assertEqual((status, body[:5]), (200, b"%PDF-"))
        self.assertIn("OFF-2026-014-report.pdf", headers["content-disposition"])
        self.assertEqual(self.call("GET", "/reports/executive.pdf", self.auditor)[2][:5], b"%PDF-")
        self.assertEqual(self.call("GET", "/reports/case/1", self.auditor)[0], 200)
        self.assertEqual(json.loads(self.call("GET", "/reports/case/1.json", self.auditor)[2])["case"]["case_key"], "OFF-2026-014")
        self.assertIn(b"Finding,Account", self.call("GET", "/reports/findings.csv", self.auditor)[2])
        self.assertEqual(self.call("GET", "/reports/case/999.pdf", self.auditor)[0], 404)

    def test_import_runs_through_validation(self) -> None:
        status, data = self.json("POST", "/api/import", self.admin, {})
        self.assertEqual((status, data["coverage"], data["grade"]), (200, "Complete", "F"))

    def test_password_sign_in_and_lockout(self) -> None:
        status, headers, _ = self.call("POST", "/api/login", body={"username": "auditor", "password": self.auditor_pass})
        self.assertEqual(status, 200)
        self.assertIn("HttpOnly", headers["set-cookie"])
        for _ in range(5):
            self.assertEqual(self.call("POST", "/api/login", body={"username": "admin", "password": "wrong-password-1"})[0], 401)
        self.assertEqual(self.call("POST", "/api/login", body={"username": "admin", "password": self.admin_pass})[0], 429)
        log = json.dumps(self.json("GET", "/api/audit", self.admin)[1])
        self.assertNotIn("wrong-password-1", log)

    def test_public_info_and_ai_status(self) -> None:
        status, info = self.json("GET", "/api/public-info")
        self.assertEqual((status, info["demo"]), (200, True))
        status, ai = self.json("GET", "/api/ai/status", self.auditor)
        self.assertEqual((status, ai["state"]), (200, "off"))  # tests run with the model turned off
        self.assertEqual(self.call("GET", "/api/ai/status")[0], 401)

    def test_sign_out_ends_the_session(self) -> None:
        token = next(t for t, (_, role) in self.ctx.demo_tokens.items() if role == "Auditor")
        session = self.sign_in(token)
        self.assertEqual(self.call("POST", "/api/logout", session, {})[0], 200)
        self.assertEqual(self.call("GET", "/api/overview", session)[0], 401)


class LegacyComponentTests(unittest.TestCase):
    def test_existing_portal_self_test_still_passes(self) -> None:
        run = subprocess.run([sys.executable, str(ROOT / "src" / "portal" / "sentinel_portal.py"), "--self-test"],
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_summary_script_falls_back_without_a_model(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp) / "in.json", Path(tmp) / "out.json"
            doc = demo_data.build_sample_assessment()
            doc["Assessment"].update(LegacyScore=None, LegacyGrade="INCOMPLETE", CoverageStatus="Incomplete", CoverageNotes=["Module C failed"])
            source.write_text(json.dumps(doc), encoding="utf-8")
            run = subprocess.run([sys.executable, str(ROOT / "src" / "ai" / "invoke_ai_summary.py"), "--input", str(source), "--output", str(target),
                                  "--endpoint", "http://127.0.0.1:9/api/generate", "--timeout", "2"], capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stderr)
            summary = json.loads(target.read_text(encoding="utf-8"))
            self.assertIn("Deterministic", summary["Source"])
            self.assertIn("not available", summary["Summary"])
            self.assertIn("Module C failed", summary["Summary"])



class AiStatusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = build_context(ROOT, demo=True, port=0, db_path=Path(self.tmp.name) / "s.sqlite", ai_enabled=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_reports_unavailable_when_nothing_listens(self) -> None:
        self.ctx.ai_config["OllamaEndpoint"] = "http://127.0.0.1:9/api/generate"
        self.assertEqual(self.ctx.ai_status()["state"], "unavailable")

    def test_reports_ready_or_missing_model_against_stub(self) -> None:
        stub = HTTPServer(("127.0.0.1", 0), OllamaStub)
        threading.Thread(target=stub.serve_forever, daemon=True).start()
        try:
            self.ctx.ai_config.update(OllamaEndpoint=f"http://127.0.0.1:{stub.server_address[1]}/api/generate", Model="stub")
            self.assertEqual(self.ctx.ai_status()["state"], "ready")
            self.ctx._ai_status = None
            self.ctx.ai_config["Model"] = "llama3.2:3b"
            status = self.ctx.ai_status()
            self.assertEqual(status["state"], "missing_model")
            self.assertIn("ollama pull llama3.2:3b", status["detail"])
        finally:
            stub.shutdown()
            stub.server_close()

    def test_remote_endpoint_is_blocked(self) -> None:
        self.ctx.ai_config["OllamaEndpoint"] = "http://192.0.2.10:11434/api/generate"
        self.assertEqual(self.ctx.ai_status()["state"], "blocked")


class DemoLifecycleTests(unittest.TestCase):
    def test_demo_database_is_rebuilt_when_seeded_on_another_day(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "demo.sqlite"
            ctx = build_context(ROOT, demo=True, port=0, db_path=db, ai_enabled=False)
            ctx.store.create_task({"title": "rehearsal task"}, "tester")
            yesterday = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
            ctx.store.set_meta("seed_date", yesterday)
            again = build_context(ROOT, demo=True, port=0, db_path=db, ai_enabled=False)
            self.assertEqual(again.startup_note, "Demo data was rebuilt for today's date.")
            self.assertFalse([t for t in again.store.list_tasks() if t["title"] == "rehearsal task"])
            same_day = build_context(ROOT, demo=True, port=0, db_path=db, ai_enabled=False)
            self.assertEqual(same_day.startup_note, "")

    def test_demo_case_numbers_are_consistent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = demo_store(tmp)
            case = store.get_case(1)
            person = store.get_identity("twhitfield")
            self.assertEqual(case["hr_separation_date"], person["hr_separation_date"])
            sign_in = datetime.date.fromisoformat(person["last_logon"])
            left = datetime.date.fromisoformat(person["hr_separation_date"])
            self.assertEqual((sign_in - left).days, 4)
            self.assertIn("4 days after separation", next(e for e in case["evidence"] if e["ref"] == "E5")["value"])
            overview = store.overview()
            self.assertEqual(overview["scan"]["score"], 100 - sum({"Critical": 15, "High": 10, "Medium": 5, "Low": 0}[f["severity"]] for f in store.list_findings()))
            self.assertEqual(overview["identities"]["separated_enabled"], 1)


class StaticAssetTests(unittest.TestCase):
    STATIC = ROOT / "src" / "app" / "static"

    def test_no_inline_scripts_or_styles_that_the_csp_would_block(self) -> None:
        import re
        for page in self.STATIC.glob("*.html"):
            text = page.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"<script(?![^>]*\bsrc=)[^>]*>", page.name)
            self.assertNotIn(" style=", text, page.name)
            self.assertNotRegex(text, r"\son[a-z]+=", page.name)
        for script in self.STATIC.rglob("*.js"):
            text = script.read_text(encoding="utf-8")
            self.assertNotIn("innerHTML", text, script.name)
            self.assertNotIn("style:", text, script.name)
            self.assertNotIn("eval(", text, script.name)

    def test_every_imported_module_exists(self) -> None:
        import re
        for script in self.STATIC.rglob("*.js"):
            for target in re.findall(r"from \"(\.[^\"]+)\"|import \"(\.[^\"]+)\"", script.read_text(encoding="utf-8")):
                path = (script.parent / (target[0] or target[1])).resolve()
                self.assertTrue(path.is_file(), f"{script.name} imports missing {path}")


if __name__ == "__main__":
    unittest.main()
