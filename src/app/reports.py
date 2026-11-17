"""Report generation: case reports, executive summary, CSV registers.

PDF output uses the built-in writer; the HTML versions are print-friendly pages served
with the application's stylesheet. All text is escaped; CSV cells that could be read as
spreadsheet formulas are neutralized.
"""
from __future__ import annotations

import csv
import html
import io
from typing import Any

from . import ai_analyst
from .db import Store, today
from .pdf_writer import SimplePdf

STATE_LABEL = {"verified": "Verified", "unverified": "Not verified", "missing": "No evidence", "conflict": "Conflict",
               "not_verified": "Not confirmed", "unknown": "Not checked"}
STATE_COLOR = {"verified": "good", "unverified": "warning", "missing": "warning", "conflict": "critical",
               "not_verified": "critical", "unknown": "warning"}
DISCLAIMER = ("This report is produced by automated technical checks and recorded attestations. It is not a compliance "
              "certification and does not replace a HIPAA risk analysis.")


def _data_label(store: Store) -> str:
    scan = store.latest_scan()
    return "SYNTHETIC DEMONSTRATION DATA - not a real organization" if (scan and scan["is_synthetic"]) else "Confidential"


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(rows: list[dict[str, Any]], columns: list[tuple[str, str]]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow([header for _, header in columns])
    for row in rows:
        writer.writerow([csv_safe(row.get(key)) for key, _ in columns])
    return ("﻿" + buffer.getvalue()).encode("utf-8")


def findings_csv(store: Store) -> bytes:
    return to_csv(store.list_findings(), [
        ("finding_id", "Finding"), ("target", "Account"), ("title", "Title"), ("category", "Category"), ("severity", "Severity"),
        ("likelihood", "Likelihood"), ("impact", "Impact"), ("risk_score", "Risk score (of 25)"), ("status", "Status"),
        ("description", "Description"), ("hipaa", "HIPAA mapping"), ("pcidss", "PCI DSS mapping"),
        ("recommendation", "Recommended action"), ("first_seen", "First seen")])


def tasks_csv(store: Store) -> bytes:
    return to_csv(store.list_tasks(), [
        ("id", "Task"), ("title", "Title"), ("status", "Status"), ("priority", "Priority"), ("assignee", "Owner"),
        ("due_date", "Due"), ("identity_sam", "Account"), ("finding_code", "Finding"), ("case_key", "Case"), ("updated_at", "Updated")])


# ---------------------------------------------------------------------------- case report
def case_report_data(store: Store, case_id: int) -> dict[str, Any] | None:
    case = store.get_case(case_id)
    if not case:
        return None
    brief = ai_analyst.explain(store, {"Enabled": False}, "case", str(case_id), use_model=False)
    return {"case": case, "brief": brief, "label": _data_label(store), "generated": today()}


def case_report_pdf(store: Store, case_id: int) -> bytes | None:
    data = case_report_data(store, case_id)
    if not data:
        return None
    case, brief = data["case"], data["brief"]
    pdf = SimplePdf(f"{case['case_key']} case report", footer=f"{case['case_key']}  |  {data['label']}")
    pdf.text(data["label"], size=8, bold=True, color="warning", gap=6)
    pdf.heading(f"Offboarding investigation {case['case_key']}", level=0)
    pdf.text(case["title"], size=11, color="muted", gap=8)
    pdf.pair("Subject", f"{case['subject_name'] or case['subject_sam']} ({case['subject_sam']}), {case['subject_title'] or ''}")
    pdf.pair("HR separation date", case["hr_separation_date"] or "Not recorded")
    pdf.pair("Case status", f"{case['status']} - opened {case['opened_at'][:10]} by {case['opened_by']}")
    pdf.pair("Report date", data["generated"])
    pdf.space(4)
    pdf.text(case["summary"] or "", size=10)

    pdf.heading("Alerts")
    if not case["alerts"]:
        pdf.text("No open alerts.", color="good")
    for alert in case["alerts"]:
        color = {"critical": "critical", "warning": "warning"}.get(alert["level"], "muted")
        pdf.bullet(f"[{alert['ref']}] {alert['title']}" + (f" - {alert['detail']}" if alert["detail"] else ""), color=color, marker="!")

    pdf.heading("Access evidence")
    category = None
    for ev in case["evidence"]:
        if ev["category"] != category:
            category = ev["category"]
            pdf.heading(category, level=2)
        pdf.pair(f"[{ev['ref']}] {ev['label']}", f"{ev['value']}  -  {STATE_LABEL[ev['state']]} (source: {ev['source']})"
                 + (f". {ev['note']}" if ev.get("note") else ""), label_width=190, color=STATE_COLOR[ev["state"]] if ev["state"] != "verified" else "ink")

    pdf.heading("Verification checklist")
    for check in case["checks"]:
        who = f" - {check['updated_by']}, {check['updated_at'][:10]}" if check.get("updated_by") and check.get("updated_at") else ""
        pdf.pair(f"[{check['ref']}] {STATE_LABEL[check['state']]}", f"{check['label']}{who}" + (f". {check['note']}" if check.get("note") else "")
                 + (f" (owner: {check['owner']})" if check.get("owner") and check["state"] != "verified" else ""),
                 label_width=120, color="ink" if check["state"] == "verified" else STATE_COLOR[check["state"]])

    pdf.heading("Analyst explanation")
    pdf.text(f"Source: {brief['source_label']}", size=8.5, color="muted")
    pdf.heading("Verified facts", level=2)
    for item in brief["verified"]:
        pdf.bullet(f"{item['text']} [{', '.join(item['refs'])}]", color="good", marker="+")
    pdf.heading("Not verified or unknown", level=2)
    for item in brief["unknown"]:
        pdf.bullet(f"{item['text']} [{', '.join(item['refs'])}]", color="warning", marker="?")
    pdf.heading("Assessment", level=2)
    pdf.text(brief["assessment"])
    pdf.heading("Next steps", level=2)
    for step in brief["next_steps"]:
        pdf.bullet(step)

    pdf.heading("Tasks")
    for task in case["tasks"]:
        due = f", due {task['due_date']}" + (" (overdue)" if task["overdue"] else "") if task["due_date"] else ""
        pdf.bullet(f"{task['title']} - {task['status']}, {task['assignee'] or 'unassigned'}{due}",
                   color="critical" if task["overdue"] else "ink")

    pdf.heading("Timeline")
    for event in case["timeline"]:
        mark = "" if event["verified"] else " (not verified)"
        pdf.pair(event["occurred_at"][:10], f"{event['title']}{mark}. {event['detail'] or ''} Source: {event['source']}.", label_width=70)

    pdf.space(8)
    pdf.text("No change was made to any account by this tool. Recommended actions are previews for a manual, approved change. "
             + DISCLAIMER, size=8.5, color="muted")
    return pdf.render()


def _page(title: str, label: str, body: str) -> bytes:
    return (
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{html.escape(title)}</title>"
        "<link rel=\"stylesheet\" href=\"/static/report.css\"></head><body>"
        f"<div class=\"sheet\"><p class=\"datalabel\">{html.escape(label)}</p>{body}"
        f"<p class=\"fine\">{html.escape(DISCLAIMER)}</p></div>"
        "<div class=\"printbar\"><button id=\"print\" type=\"button\">Print or save as PDF</button></div>"
        "<script src=\"/static/js/report.js\"></script></body></html>"
    ).encode("utf-8")


def case_report_html(store: Store, case_id: int) -> bytes | None:
    data = case_report_data(store, case_id)
    if not data:
        return None
    case, brief, e = data["case"], data["brief"], html.escape
    parts = [
        f"<h1>Offboarding investigation {e(case['case_key'])}</h1><p class=\"lead\">{e(case['title'])}</p>",
        "<dl class=\"facts\">"
        f"<dt>Subject</dt><dd>{e(case['subject_name'] or case['subject_sam'])} ({e(case['subject_sam'])}), {e(case['subject_title'] or '')}</dd>"
        f"<dt>HR separation date</dt><dd>{e(case['hr_separation_date'] or 'Not recorded')}</dd>"
        f"<dt>Status</dt><dd>{e(case['status'])}, opened {e(case['opened_at'][:10])} by {e(case['opened_by'])}</dd>"
        f"<dt>Report date</dt><dd>{e(data['generated'])}</dd></dl>",
        f"<p>{e(case['summary'] or '')}</p><h2>Alerts</h2><ul class=\"alerts\">",
    ]
    parts += [f"<li class=\"{e(a['level'])}\"><strong>{e(a['title'])}</strong> <span class=\"ref\">{e(a['ref'])}</span>"
              f"<br>{e(a['detail'])}</li>" for a in case["alerts"]] or ["<li>No open alerts.</li>"]
    parts.append("</ul><h2>Access evidence</h2><table><thead><tr><th>Ref</th><th>Area</th><th>Evidence</th><th>Value</th>"
                 "<th>State</th><th>Source</th></tr></thead><tbody>")
    for ev in case["evidence"]:
        parts.append(f"<tr><td>{e(ev['ref'])}</td><td>{e(ev['category'])}</td><td>{e(ev['label'])}</td>"
                     f"<td>{e(ev['value'])}{'<br><small>' + e(ev['note']) + '</small>' if ev.get('note') else ''}</td>"
                     f"<td><span class=\"state {e(ev['state'])}\">{e(STATE_LABEL[ev['state']])}</span></td><td>{e(ev['source'])}</td></tr>")
    parts.append("</tbody></table><h2>Verification checklist</h2><table><thead><tr><th>Ref</th><th>Check</th><th>State</th>"
                 "<th>Recorded by</th><th>Note</th></tr></thead><tbody>")
    for check in case["checks"]:
        parts.append(f"<tr><td>{e(check['ref'])}</td><td>{e(check['label'])}</td>"
                     f"<td><span class=\"state {e(check['state'])}\">{e(STATE_LABEL[check['state']])}</span></td>"
                     f"<td>{e(check.get('updated_by') or 'Owner: ' + (check.get('owner') or 'unassigned'))}</td><td>{e(check.get('note') or '')}</td></tr>")
    parts.append(f"</tbody></table><h2>Analyst explanation</h2><p class=\"fine\">Source: {e(brief['source_label'])}</p><h3>Verified facts</h3><ul>")
    parts += [f"<li>{e(i['text'])} <span class=\"ref\">{e(', '.join(i['refs']))}</span></li>" for i in brief["verified"]]
    parts.append("</ul><h3>Not verified or unknown</h3><ul>")
    parts += [f"<li>{e(i['text'])} <span class=\"ref\">{e(', '.join(i['refs']))}</span></li>" for i in brief["unknown"]]
    parts.append(f"</ul><h3>Assessment</h3><p>{e(brief['assessment'])}</p><h3>Next steps</h3><ol>")
    parts += [f"<li>{e(s)}</li>" for s in brief["next_steps"]]
    parts.append("</ol><h2>Tasks</h2><table><thead><tr><th>Task</th><th>Status</th><th>Owner</th><th>Due</th></tr></thead><tbody>")
    parts += [f"<tr><td>{e(t['title'])}</td><td>{e(t['status'])}</td><td>{e(t['assignee'] or 'Unassigned')}</td>"
              f"<td>{e(t['due_date'] or '')}{' (overdue)' if t['overdue'] else ''}</td></tr>" for t in case["tasks"]]
    parts.append("</tbody></table><h2>Timeline</h2><table><thead><tr><th>Date</th><th>Event</th><th>Source</th></tr></thead><tbody>")
    parts += [f"<tr><td>{e(ev['occurred_at'][:10])}</td><td><strong>{e(ev['title'])}</strong>{'' if ev['verified'] else ' (not verified)'}"
              f"<br>{e(ev['detail'] or '')}</td><td>{e(ev['source'])}</td></tr>" for ev in case["timeline"]]
    parts.append("</tbody></table><p class=\"fine\">No change was made to any account by this tool. Recommended actions are previews "
                 "for a manual, approved change.</p>")
    return _page(f"{case['case_key']} case report", data["label"], "".join(parts))


# ---------------------------------------------------------------------------- executive summary
def executive_data(store: Store) -> dict[str, Any]:
    return {"overview": store.overview(), "label": _data_label(store), "generated": today(),
            "brief": ai_analyst.explain(store, {"Enabled": False}, "posture", use_model=False),
            "findings": store.list_findings()}


def _score_text(scan: dict[str, Any] | None) -> str:
    if not scan:
        return "No scan imported"
    if scan["score"] is None:
        return f"No score - scan coverage {scan['coverage'].lower()}"
    suffix = "" if scan["coverage"] == "Complete" else " (provisional: coverage was partial)"
    return f"{scan['score']}/100, grade {scan['grade']}{suffix}"


def executive_pdf(store: Store) -> bytes:
    data = executive_data(store)
    ov, scan, brief = data["overview"], data["overview"]["scan"], data["brief"]
    pdf = SimplePdf("Identity security summary", footer=f"Identity security summary  |  {data['label']}")
    pdf.text(data["label"], size=8, bold=True, color="warning", gap=6)
    pdf.heading("Identity security summary", level=0)
    pdf.text(f"{scan['domain'] if scan else 'No domain'} - report date {data['generated']}", size=11, color="muted", gap=8)
    pdf.pair("Posture score", _score_text(scan))
    if scan:
        pdf.pair("Latest scan", f"{scan['scanned_at'][:10]} ({scan['source']}); coverage {scan['coverage']}")
        for note in scan["coverage_notes"]:
            pdf.pair("Coverage note", note, color="warning")
        pdf.pair("Backup readiness", scan["backup_gate"]["message"], color="ink" if scan["backup_gate"]["allowed"] else "warning")
    pdf.pair("Open findings", ", ".join(f"{k} {v}" for k, v in ov["severity"].items()))
    pdf.pair("Accounts", f"{ov['identities']['total']} total, {ov['identities']['privileged']} privileged, "
             f"{ov['identities']['separated_enabled']} enabled after HR separation")
    pdf.pair("Work queue", f"{ov['queue']['open']} open, {ov['queue']['overdue']} overdue, {ov['queue']['unassigned']} unassigned")
    pdf.heading("Assessment")
    pdf.text(brief["assessment"])
    pdf.heading("What to do first")
    for step in brief["next_steps"]:
        pdf.bullet(step)
    pdf.heading("What is not verified")
    for item in brief["unknown"] or [{"text": "Nothing outstanding.", "refs": []}]:
        pdf.bullet(item["text"], color="warning", marker="?")
    pdf.heading("Open findings")
    for f in data["findings"]:
        if f["status"] == "Resolved":
            continue
        risk = f"risk {f['risk_score']}/25" if f["risk_score"] is not None else "risk not scored"
        pdf.pair(f"{f['finding_id']}  {f['severity']}", f"{f['target']}: {f['title']} ({risk}; {f['status']})",
                 label_width=110, color="critical" if f["severity"] == "Critical" else "ink")
    pdf.space(8)
    pdf.text(DISCLAIMER, size=8.5, color="muted")
    return pdf.render()


def executive_html(store: Store) -> bytes:
    data, e = executive_data(store), html.escape
    ov, scan, brief = data["overview"], data["overview"]["scan"], data["brief"]
    parts = [f"<h1>Identity security summary</h1><p class=\"lead\">{e(scan['domain'] if scan else 'No scan imported')}, "
             f"report date {e(data['generated'])}</p><dl class=\"facts\"><dt>Posture score</dt><dd>{e(_score_text(scan))}</dd>"]
    if scan:
        parts.append(f"<dt>Latest scan</dt><dd>{e(scan['scanned_at'][:10])} ({e(scan['source'])}); coverage {e(scan['coverage'])}</dd>"
                     f"<dt>Backup readiness</dt><dd>{e(scan['backup_gate']['message'])}</dd>")
    parts.append(f"<dt>Open findings</dt><dd>{e(', '.join(f'{k} {v}' for k, v in ov['severity'].items()))}</dd>"
                 f"<dt>Work queue</dt><dd>{ov['queue']['open']} open, {ov['queue']['overdue']} overdue</dd></dl>"
                 f"<h2>Assessment</h2><p>{e(brief['assessment'])}</p><h2>What to do first</h2><ol>")
    parts += [f"<li>{e(s)}</li>" for s in brief["next_steps"]]
    parts.append("</ol><h2>What is not verified</h2><ul>")
    parts += [f"<li>{e(i['text'])}</li>" for i in brief["unknown"]] or ["<li>Nothing outstanding.</li>"]
    parts.append("</ul><h2>Open findings</h2><table><thead><tr><th>Finding</th><th>Account</th><th>Issue</th><th>Severity</th>"
                 "<th>Risk</th><th>Status</th></tr></thead><tbody>")
    parts += [f"<tr><td>{e(f['finding_id'])}</td><td>{e(f['target'])}</td><td>{e(f['title'])}</td><td>{e(f['severity'])}</td>"
              f"<td>{f['risk_score'] if f['risk_score'] is not None else 'n/a'}</td><td>{e(f['status'])}</td></tr>"
              for f in data["findings"] if f["status"] != "Resolved"]
    parts.append("</tbody></table>")
    return _page("Identity security summary", data["label"], "".join(parts))
