"""Validate and normalize an AD-Sentinel assessment document before it is stored.

The PowerShell orchestrator writes ``Sentinel_Assessment_Latest.json``. Older or damaged
files can be missing risk fields or can carry a clean-looking grade even though a module
failed. This module never trusts those values blindly:

* missing risk fields are filled from the finding catalog and flagged as ``risk_estimated``;
  if the finding ID is unknown the fields stay empty and the finding is flagged;
* any failed module, or a scan with zero identities, forces grade ``INCOMPLETE`` with no score.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

CATALOG_PATH = Path(__file__).resolve().parent / "catalog.json"
SEVERITY_PENALTY = {"Critical": 15, "High": 10, "Medium": 5, "Low": 0}
SEVERITIES = ("Critical", "High", "Medium", "Low")
MAX_FINDINGS = 5000
MAX_IDENTITIES = 20000


class IngestError(ValueError):
    """The document is not a usable assessment."""


def load_catalog() -> dict[str, dict[str, Any]]:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def risk_rating(score: int | None) -> str | None:
    if score is None:
        return None
    if score >= 20:
        return "Critical"
    if score >= 12:
        return "High"
    if score >= 6:
        return "Medium"
    return "Low"


def grade_for(score: int) -> str:
    for floor, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= floor:
            return letter
    return "F"


def _text(value: Any, limit: int = 4000) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(v) for v in value)
    return str(value).strip()[:limit]


def _level(value: Any) -> int | None:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if 1 <= number <= 5 else None


def _date(value: Any) -> str | None:
    text = _text(value, 40)
    return text[:10] if len(text) >= 10 and text[4] == "-" and text[7] == "-" else None


def normalize_finding(raw: dict[str, Any], catalog: dict[str, dict[str, Any]]) -> dict[str, Any]:
    finding_id = _text(raw.get("FindingID"), 16)
    target = _text(raw.get("TargetIdentity"), 200)
    if not finding_id or not target:
        raise IngestError("A finding is missing FindingID or TargetIdentity.")
    entry = catalog.get(finding_id)
    notes: list[str] = []

    severity = _text(raw.get("Severity"), 16)
    if severity not in SEVERITIES:
        severity = entry["severity"] if entry else "Medium"
        notes.append("severity")

    likelihood = _level(raw.get("Likelihood"))
    impact = _level(raw.get("Impact"))
    estimated = False
    if likelihood is None or impact is None:
        if entry:
            likelihood = likelihood or entry["likelihood"]
            impact = impact or entry["impact"]
            estimated = True
            notes.append("likelihood/impact (catalog baseline used)")
        else:
            notes.append("likelihood/impact (unknown finding type; left empty)")
    score = likelihood * impact if likelihood and impact else None

    return {
        "finding_id": finding_id,
        "target": target,
        "title": _text(raw.get("FindingTitle"), 200) or (entry["title"] if entry else finding_id),
        "category": _text(raw.get("Category"), 80) if _text(raw.get("Category")) in {e["category"] for e in catalog.values()}
        else (entry["category"] if entry else "Uncategorized"),
        "severity": severity,
        "likelihood": likelihood,
        "impact": impact,
        "risk_score": score,
        "risk_rating": risk_rating(score),
        "risk_estimated": estimated,
        "stride": _text(raw.get("STRIDE"), 200) or (", ".join(entry["stride"]) if entry else ""),
        "cia": _text(raw.get("CIA"), 200) or (", ".join(entry["cia"]) if entry else ""),
        "description": _text(raw.get("IssueDescription")),
        "rationale": _text(raw.get("RiskRationale")),
        "hipaa": _text(raw.get("HIPAA_Citation"), 600) or (entry["hipaa"] if entry else ""),
        "pcidss": _text(raw.get("PCIDSS_Citation"), 600) or (entry["pcidss"] if entry else ""),
        "recommendation": _text(raw.get("RemediationAction"), 1000) or (entry["recommendation"] if entry else ""),
        "normalization_notes": notes,
    }


def _modules(raw: Any) -> list[dict[str, Any]]:
    modules: list[dict[str, Any]] = []
    if isinstance(raw, dict):
        for key, value in raw.items():
            if isinstance(value, dict):
                modules.append({
                    "key": _text(key, 8),
                    "name": _text(value.get("Name"), 80) or _text(key, 8),
                    "status": _text(value.get("Status"), 20) or "Unknown",
                    "detail": _text(value.get("Detail"), 500),
                    "findings": int(value.get("Findings") or 0),
                })
    return modules


def normalize_assessment(document: Any) -> dict[str, Any]:
    """Return ``{"scan", "findings", "identities", "warnings"}`` or raise IngestError."""
    if not isinstance(document, dict):
        raise IngestError("Assessment file must contain a JSON object.")
    state = document.get("State") if isinstance(document.get("State"), dict) else document
    assessment = state.get("Assessment")
    if not isinstance(assessment, dict):
        raise IngestError("Assessment section is missing.")
    raw_findings = assessment.get("Findings") or []
    if isinstance(raw_findings, dict):  # PowerShell emits a bare object for a single finding
        raw_findings = [raw_findings]
    if not isinstance(raw_findings, list) or len(raw_findings) > MAX_FINDINGS:
        raise IngestError("Findings must be a list of reasonable size.")

    catalog = load_catalog()
    warnings: list[str] = []
    findings = []
    seen: set[str] = set()
    for raw in raw_findings:
        if not isinstance(raw, dict):
            raise IngestError("Each finding must be an object.")
        item = normalize_finding(raw, catalog)
        key = f"{item['finding_id']}|{item['target'].lower()}"
        if key in seen:
            continue
        seen.add(key)
        if item["normalization_notes"]:
            warnings.append(f"{item['finding_id']} / {item['target']}: filled " + ", ".join(item["normalization_notes"]))
        findings.append(item)

    modules = _modules(assessment.get("ModuleStatus"))
    failed = [m for m in modules if m["status"] == "Failed"]
    reduced = [m for m in modules if m["status"] in ("Skipped", "Partial")]
    total_users = int(assessment.get("TotalUsers") or 0)

    notes = [str(n)[:500] for n in (assessment.get("CoverageNotes") or []) if n] if isinstance(
        assessment.get("CoverageNotes"), list) else []
    coverage = "Complete"
    if failed or total_users == 0:
        coverage = "Incomplete"
    elif reduced or not modules:
        coverage = "Partial"
    if not modules:
        notes.append("No module status was reported with this scan.")
    if total_users == 0:
        notes.append("The scan reported zero identities.")
    for module in failed:
        note = f"{module['name']} failed: {module['detail'] or 'no detail'}"
        if not any(module["name"] in n for n in notes):
            notes.append(note)

    penalty = sum(SEVERITY_PENALTY[f["severity"]] for f in findings)
    computed = max(0, min(100, 100 - penalty))
    reported_grade = _text(assessment.get("LegacyGrade"), 16)
    if coverage == "Incomplete":
        score, grade = None, "INCOMPLETE"
        if reported_grade in ("A", "B", "C", "D", "F"):
            warnings.append(
                f"Scan reported grade {reported_grade} but coverage is incomplete; the grade was withheld.")
    else:
        score, grade = computed, grade_for(computed)
        reported = assessment.get("LegacyScore")
        if isinstance(reported, int) and reported != computed:
            warnings.append(f"Reported score {reported} did not match the findings; recalculated as {computed}.")

    scored = [f["risk_score"] for f in findings if f["risk_score"] is not None]
    gate = state.get("BackupSafetyGate") if isinstance(state.get("BackupSafetyGate"), dict) else {}
    scan = {
        "scanned_at": _text(assessment.get("Timestamp"), 40),
        "domain": _text(assessment.get("Domain"), 120) or "unknown",
        "is_synthetic": bool(assessment.get("IsSynthetic")),
        "score": score,
        "grade": grade,
        "coverage": coverage,
        "coverage_notes": notes,
        "max_risk": max(scored) if scored else None,
        "avg_risk": round(sum(scored) / len(scored), 1) if scored else None,
        "total_users": total_users,
        "enabled_users": int(assessment.get("EnabledUsers") or 0),
        "modules": modules,
        "backup_gate": {
            # Fail closed: anything other than an explicit boolean true is treated as blocked.
            "allowed": gate.get("Allowed") is True,
            "status": _text(gate.get("Status"), 20) or "BLOCKED",
            "reason": _text(gate.get("ReasonCode"), 80) or "NO_GATE_RESULT",
            "message": _text(gate.get("Message"), 500) or "No backup readiness result was supplied with this scan.",
            "backup_time": _text(gate.get("BackupTime"), 40) or None,
        },
    }
    if not scan["scanned_at"]:
        raise IngestError("Assessment timestamp is missing.")

    identities = []
    raw_ids = assessment.get("IdentityInventory") or []
    if isinstance(raw_ids, dict):
        raw_ids = [raw_ids]
    if not isinstance(raw_ids, list) or len(raw_ids) > MAX_IDENTITIES:
        raise IngestError("IdentityInventory must be a list of reasonable size.")
    for raw in raw_ids:
        if not isinstance(raw, dict) or not _text(raw.get("SamAccountName")):
            continue
        groups = raw.get("Groups") or []
        if isinstance(groups, str):
            groups = [groups]
        identities.append({
            "sam": _text(raw.get("SamAccountName"), 64),
            "display_name": _text(raw.get("DisplayName"), 120) or _text(raw.get("SamAccountName"), 64),
            "title": _text(raw.get("Title"), 120),
            "department": _text(raw.get("Department"), 120),
            "email": _text(raw.get("Email"), 200),
            "account_type": _text(raw.get("AccountType"), 40) or "Workforce",
            "enabled": bool(raw.get("Enabled")),
            "privileged": bool(raw.get("Privileged")),
            "hr_status": _text(raw.get("HRStatus"), 40) or "Unknown",
            "last_logon": _date(raw.get("LastLogon")),
            "password_last_set": _date(raw.get("PasswordLastSet")),
            "created": _date(raw.get("Created")),
            "groups": [_text(g, 120) for g in groups if _text(g)][:200],
        })
    if not identities:
        warnings.append("This scan did not include an identity inventory.")

    return {"scan": scan, "findings": findings, "identities": identities, "warnings": warnings}


def load_assessment_file(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise IngestError(f"No assessment file found at {path}.")
    if path.stat().st_size > 50 * 1024 * 1024:
        raise IngestError("Assessment file is unexpectedly large.")
    try:
        document = json.loads(path.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise IngestError(f"Assessment file is not valid JSON: {exc}") from exc
    return normalize_assessment(document)
