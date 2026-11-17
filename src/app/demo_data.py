"""Synthetic demonstration data.

Every person, account, date and event in this module is invented. Nothing here was read
from a real directory. Dates are generated relative to "today" so the demo always looks
current. The scan part is produced in the same JSON shape the PowerShell orchestrator
writes, and is loaded through the normal ingest path.
"""
from __future__ import annotations

import datetime
from typing import Any

from .db import Store, now_iso
from .ingest import load_catalog, normalize_assessment

DOMAIN = "Healthclinic.local"
IT = "Alex Rivera (IT provider)"
MANAGER = "Morgan Lee (Clinic manager)"
HR = "Priya Shah (HR)"
CASE_KEY = "OFF-2026-014"


def _day(offset: int) -> str:
    return (datetime.date.today() + datetime.timedelta(days=offset)).isoformat()


def _stamp(offset: int, hour: int = 9, minute: int = 0) -> str:
    return f"{_day(offset)}T{hour:02d}:{minute:02d}:00Z"


PEOPLE: list[dict[str, Any]] = [
    # sam, name, title, department, type, privileged, hr, logon(days ago), pwd(days ago), created(days ago), groups, manager
    dict(sam="jcarter", name="Julia Carter", title="Lead Physician", dept="Clinical Services", type="Workforce", priv=False,
         hr="Active", logon=1, pwd=41, made=1900, groups=["Clinic-Clinical", "EMR-Clinical-Users"], manager="Practice owner"),
    dict(sam="mnguyen", name="Michael Nguyen", title="Physician Assistant", dept="Clinical Services", type="Workforce", priv=False,
         hr="Active", logon=1, pwd=22, made=1100, groups=["Clinic-Clinical", "EMR-Clinical-Users"], manager="Julia Carter"),
    dict(sam="sokafor", name="Sarah Okafor", title="Registered Nurse", dept="Nursing", type="Workforce", priv=False,
         hr="Active", logon=2, pwd=58, made=820, groups=["Clinic-Clinical", "EMR-Clinical-Users"], manager="Julia Carter"),
    dict(sam="dreyes", name="Daniel Reyes", title="Office Manager", dept="Practice Administration", type="Workforce", priv=False,
         hr="Active", logon=1, pwd=30, made=1500, groups=["Clinic-Admin-Staff", "Billing-Reports"], manager="Practice owner"),
    dict(sam="lbrooks", name="Lisa Brooks", title="Medical Assistant", dept="Clinical Services", type="Workforce", priv=False,
         hr="Active", logon=6, pwd=12, made=640, groups=["Clinic-Clinical", "EMR-Clinical-Users"], manager="Sarah Okafor"),
    dict(sam="rpatel", name="Raj Patel", title="Radiologic Technologist", dept="Imaging", type="Workforce", priv=False,
         hr="Not in HR records", logon=210, pwd=260, made=980, groups=["Clinic-Clinical", "PACS-Imaging-Users"], manager="Julia Carter"),
    dict(sam="twhitfield", name="Tessa Whitfield", title="Medical Records Clerk", dept="Health Information", type="Workforce", priv=False,
         hr="Separated", logon=12, pwd=190, made=1260, groups=["EMR-Records-Users", "VPN-Remote-Access", "Shared-Scans-RW"],
         manager="Daniel Reyes", separation=-16),
    dict(sam="amartinez", name="Ana Martinez", title="Front Desk Receptionist", dept="Patient Access", type="Workforce", priv=True,
         hr="Active", logon=1, pwd=47, made=410, groups=["Clinic-Front-Desk", "Clinic-IT-Support"], manager="Daniel Reyes"),
    dict(sam="nhire_pending", name="Pending New Hire", title="Clinical Coordinator", dept="Clinical Services", type="Workforce", priv=False,
         hr="Not in HR records", logon=None, pwd=105, made=105, groups=["Clinic-Clinical"], manager="Daniel Reyes"),
    dict(sam="ctr_billing", name="Kevin Walsh (Contractor)", title="Medical Billing Contractor", dept="Revenue Cycle", type="Workforce",
         priv=False, hr="Active", logon=4, pwd=75, made=300, groups=["Billing-Reports"], manager="Daniel Reyes"),
    dict(sam="kiosk_intake", name="Intake Kiosk", title="Shared Patient Intake Kiosk", dept="Patient Access", type="Kiosk", priv=False,
         hr="Unknown", logon=1, pwd=200, made=500, groups=["Kiosk-Devices"], manager=None),
    dict(sam="svc_emr_sync", name="EMR Sync Service", title="Service Account - EMR Integration", dept="Information Technology",
         type="Service", priv=False, hr="Unknown", logon=1, pwd=150, made=700, groups=["Service-Accounts"], manager=None),
    dict(sam="da_admin", name="Marcus Hale (Tier-0 Admin)", title="IT Systems Administrator", dept="Information Technology",
         type="Administrator", priv=True, hr="Active", logon=1, pwd=20, made=1700, groups=["Domain Admins"], manager="Practice owner"),
    dict(sam="Administrator", name="Built-in Administrator", title="Built-in account", dept="", type="Administrator", priv=True,
         hr="Unknown", logon=60, pwd=400, made=2000, groups=["Domain Admins", "Administrators"], manager=None),
]

# finding id, target, likelihood, impact, severity override, description, rationale
FINDINGS: list[tuple[str, str, int, int, str | None, str, str]] = [
    ("PRV-01", "amartinez", 5, 5, None,
     "Principal 'amartinez' holds unapproved administrative privilege: Domain Admins [nested via Clinic-IT-Support]. "
     "Immediate granting group(s): Clinic-IT-Support.",
     "Base (PRV-01): L=4, I=5; Privilege granted via nested group inheritance (harder to spot in basic reviews) (L=5, I=5)"),
    ("IAM-04", "twhitfield", 5, 4, None,
     f"HR ledger marks 'twhitfield' as Terminated (separation date: {_day(-16)}) but the directory account is still enabled. "
     f"Last recorded sign-in: {_day(-12)}. A sign-in was recorded AFTER the separation date.",
     "Base (IAM-04): L=4, I=4; Sign-in recorded after the HR separation date (L=5)"),
    ("IAM-02", "rpatel", 5, 4, None,
     f"Enabled workforce account inactive for 210 days (lastLogonTimestamp: {_day(-210)}; password age: 260 days).",
     "Base (IAM-02): L=4, I=4; Account absent from HR roster (likely unrevoked termination) (+1 Likelihood)"),
    ("PWD-02", "kiosk_intake", 5, 4, None,
     "PASSWD_NOTREQD (UAC 0x20) is set; account permits blank passwords bypassing policy.",
     "Base (PWD-02): L=4, I=4; Shared physical intake kiosk with PASSWD_NOTREQD exposed in clinic lobby (L=5, I=4)"),
    ("KERB-01", "svc_emr_sync", 4, 4, None,
     "User account exposes SPN(s) [HTTP/emr.healthclinic.local]. Encryption: Unset (defaults to RC4-HMAC 0x17 fallback); "
     "Password age: 150 days; Privileged: False; Protected Users: False.",
     "Base (KERB-01): L=3, I=4; RC4-HMAC (0x17) permitted; tickets crack rapidly offline on commodity GPUs (+1 Likelihood); "
     "Backs clinical EMR synchronization (High healthcare operational & ePHI impact)"),
    ("IAM-03", "nhire_pending", 3, 3, None,
     f"Enabled account provisioned {_day(-105)} (105 days ago) has no recorded logon (lastLogonTimestamp is null).",
     "Base (IAM-03): L=3, I=3"),
    ("PWD-01", "ctr_billing", 3, 3, None,
     "DONT_EXPIRE_PASSWORD (UAC 0x10000) is set; password last set 75 days ago (Workforce Account).",
     "Base (PWD-01): L=3, I=3; Interactive account has DONT_EXPIRE_PASSWORD set (pwd age: 75 days)"),
    ("TRN-01", "dreyes", 4, 3, None,
     f"Security awareness training completed {_day(-520)} (520 days ago; overdue by 155 days). Dept: Practice Administration; Role: Office Manager.",
     "Base (TRN-01): L=3, I=2; Training overdue by 155 days (+1 Likelihood); Clinical/administrative role (Office Manager) handles ePHI directly (+1 Impact)"),
    ("TRN-01", "sokafor", 3, 3, None,
     f"Security awareness training completed {_day(-400)} (400 days ago; overdue by 35 days). Dept: Nursing; Role: Registered Nurse.",
     "Base (TRN-01): L=3, I=2; Clinical/administrative role (Registered Nurse) handles ePHI directly (+1 Impact)"),
    ("TRN-02", "rpatel", 3, 3, None,
     "Enabled workforce member in 'Imaging' (Radiologic Technologist) has no record in HR_Training_Ledger.csv.",
     "Base (TRN-02): L=3, I=3"),
    ("TRN-03", "tmorales", 1, 2, None,
     "HR training record (Dept: Imaging; Role: Radiology Scheduler) has no matching Active Directory account.",
     "Base (TRN-03): L=1, I=2"),
]


def build_sample_assessment() -> dict[str, Any]:
    """A synthetic document in the shape of Sentinel_Assessment_Latest.json."""
    catalog = load_catalog()
    findings = []
    for number, (fid, target, likelihood, impact, severity, description, rationale) in enumerate(FINDINGS, start=1):
        entry = catalog[fid]
        score = likelihood * impact
        findings.append({
            "RecordID": f"FND-{number:03d}", "Timestamp": _stamp(-2, 2, 5), "FindingID": fid, "FindingTitle": entry["title"],
            "Category": entry["category"], "Module": "", "TargetIdentity": target, "Severity": severity or entry["severity"],
            "STRIDE": ", ".join(entry["stride"]), "CIA": ", ".join(entry["cia"]), "Likelihood": likelihood, "Impact": impact,
            "RiskScore": score, "RiskScoreText": f"{score}/25", "RiskRationale": rationale, "IssueDescription": description,
            "HIPAA_Citation": entry["hipaa"], "PCIDSS_Citation": entry["pcidss"], "RemediationAction": entry["recommendation"],
        })
    inventory = [{
        "SamAccountName": p["sam"], "DisplayName": p["name"], "Title": p["title"], "Department": p["dept"],
        "Email": f"{p['sam'].lower()}@healthclinic.local", "Enabled": True, "AccountType": p["type"], "Privileged": p["priv"],
        "HRStatus": p["hr"], "LastLogon": _day(-p["logon"]) if p["logon"] is not None else None,
        "PasswordLastSet": _day(-p["pwd"]), "Created": _day(-p["made"]), "Groups": p["groups"],
    } for p in PEOPLE]
    modules = {key: {"Name": name, "Status": "Completed", "Detail": "", "Findings": 0, "ElapsedSeconds": 0.1} for key, name in (
        ("B", "Privileged Access Review"), ("A", "Inactivity & Dormancy Audit"), ("C", "Credential Hygiene & Policy"),
        ("D", "Kerberos Attack Surface"), ("E", "Workforce Compliance Reconciliation"))}
    return {
        "Assessment": {
            "Timestamp": _stamp(-2, 2, 5), "Domain": DOMAIN, "DomainController": "SYNTHETIC-DC", "IsSynthetic": True,
            "TotalUsers": len(PEOPLE), "EnabledUsers": len(PEOPLE), "LegacyScore": 20, "LegacyGrade": "F",
            "CoverageStatus": "Complete", "CoverageNotes": [], "ModuleStatus": modules, "Findings": findings,
            "IdentityInventory": inventory,
        },
        "BackupSafetyGate": {
            "Allowed": False, "Status": "BLOCKED", "ReasonCode": "NO_BACKUP_FOUND",
            "Message": "No server backup record was found, and no restore test has been verified. Automated fixes stay disabled.",
            "BackupTime": None,
        },
    }


TREND = [(-37, 0, 16, 25), (-30, 0, 15, 25), (-23, 5, 14, 25), (-16, 10, 13, 25), (-9, 15, 12, 25)]


def seed(store: Store) -> None:
    """Populate an empty database with the synthetic clinic. Safe to call once."""
    if store.get_meta("seeded"):
        return
    with store.tx() as conn:
        for offset, score, count, peak in TREND:
            conn.execute(
                """INSERT INTO scans(scanned_at, imported_at, domain, source, is_synthetic, score, grade, coverage, max_risk,
                   avg_risk, total_users, enabled_users, finding_count) VALUES(?,?,?,?,1,?,?,?,?,?,?,?,?)""",
                (_stamp(offset, 2, 5), now_iso(), DOMAIN, "Synthetic demo history", score, "F", "Complete", peak, 13.0,
                 len(PEOPLE), len(PEOPLE), count))
    store.save_scan(normalize_assessment(build_sample_assessment()), "Synthetic demo scan")

    for p in PEOPLE:
        store.upsert_identity_details(p["sam"], manager=p.get("manager"),
                                      hr_separation_date=_day(p["separation"]) if p.get("separation") else None)
        store.add_event(p["sam"], _stamp(-p["made"]), "account", "Account created", "Directory account provisioned.", "Directory scan", True)
        store.add_event(p["sam"], _stamp(-p["pwd"]), "account", "Password last changed", "", "Directory scan", True)
        if p["logon"] is not None and p["sam"] != "twhitfield":
            store.add_event(p["sam"], _stamp(-p["logon"], 8, 12), "signin", "Last recorded sign-in",
                            "Replicated timestamp; later sign-ins within about 14 days may not be shown.", "Directory scan", True)

    ev = store.add_event
    ev("twhitfield", _stamp(-1260), "hr", "Hired as Medical Records Clerk", "Start date in HR ledger.", "HR ledger", True)
    ev("twhitfield", _stamp(-400), "access", "Added to EMR-Records-Users", "Grants access to the medical records application.", "Directory scan", True)
    ev("twhitfield", _stamp(-95), "access", "Added to VPN-Remote-Access", "Reason for remote access is not documented.", "Directory scan", False)
    ev("twhitfield", _stamp(-16, 17, 0), "hr", "Separation recorded by HR", "Last working day. Voluntary resignation.", "HR ledger", True)
    ev("twhitfield", _stamp(-16, 17, 30), "hr", "HR says IT was told by email", "No offboarding ticket or email is on file.", "HR (verbal)", False)
    ev("twhitfield", _stamp(-15, 10, 0), "asset", "Laptop returned", "Asset register entry CL-LT-031.", "Asset register", True)
    ev("twhitfield", _stamp(-12, 19, 42), "signin", "Sign-in recorded after separation",
       "Four days after the separation date. Source device not yet identified.", "Directory scan", True)
    ev("twhitfield", _stamp(-2, 2, 5), "finding", "Scan flagged enabled account for separated staff", "Finding IAM-04.", "Directory scan", True)
    ev("twhitfield", _stamp(-2, 9, 15), "case", f"Investigation {CASE_KEY} opened", "Opened by the IT provider.", "Case record", True)
    ev("amartinez", _stamp(-45, 14, 20), "access", "Added to Clinic-IT-Support", "That group is nested in Domain Admins. Added by da_admin.", "Security log (event 4728)", True)
    ev("amartinez", _stamp(-45, 14, 25), "access", "Reason for the group change", "No change request is on file.", "Change log", False)
    ev("rpatel", _stamp(-214), "hr", "Reported as left the clinic", "Mentioned by a colleague; HR has no record for this person.", "Clinic manager (verbal)", False)
    ev("svc_emr_sync", _stamp(-150), "account", "Service password rotated", "Manual rotation by IT provider.", "Change log", True)

    case_id = store.create_case({
        "case_key": CASE_KEY, "title": "Access still active after employee separation", "subject_sam": "twhitfield",
        "status": "Open", "opened_at": _stamp(-2, 9, 15), "opened_by": IT, "hr_separation_date": _day(-16),
        "summary": ("HR recorded Tessa Whitfield's last working day, but her directory account is still enabled and shows a "
                    "sign-in after that date. This case tracks what is confirmed, what is still unknown, and who is following up."),
        "evidence": [
            dict(category="HR", label="Separation date", value=_day(-16), source="HR ledger", observed_at=_day(-16), state="verified"),
            dict(category="HR", label="Separation type", value="Voluntary resignation", source="HR ledger", observed_at=_day(-16), state="verified"),
            dict(category="HR", label="Manager confirmation of last working day", value="No reply on file", source="Clinic manager",
                 state="missing", note="Requested by email; not answered yet"),
            dict(category="Directory", label="Account status", value="Enabled at the last scan, 14 days after separation", source="Directory scan",
                 observed_at=_day(-2), state="conflict", note="Expected: disabled on the last working day"),
            dict(category="Directory", label="Last recorded sign-in", value=f"{_day(-12)} (4 days after separation)", source="Directory scan",
                 observed_at=_day(-2), state="conflict",
                 note="Replicated timestamp. It records a real sign-in; later sign-ins within about 14 days may not be shown"),
            dict(category="Directory", label="Password last changed", value=f"{_day(-190)} (not reset at separation)", source="Directory scan",
                 observed_at=_day(-2), state="verified"),
            dict(category="Access", label="Group: EMR-Records-Users", value="Member. Grants medical records application access",
                 source="Directory scan", observed_at=_day(-2), state="verified"),
            dict(category="Access", label="Group: VPN-Remote-Access", value="Member. Allows sign-in from outside the clinic",
                 source="Directory scan", observed_at=_day(-2), state="verified"),
            dict(category="Access", label="Group: Shared-Scans-RW", value="Member. Read and write on the scanned documents share",
                 source="Directory scan", observed_at=_day(-2), state="verified"),
            dict(category="Access", label="EMR application account", value="Not checked", source="EMR vendor", state="missing",
                 note="The EMR keeps its own accounts; a vendor access report has not been requested"),
            dict(category="Access", label="Mailbox forwarding and delegation", value="Not checked", source="Mail administration", state="missing"),
            dict(category="Activity", label="Device used for the sign-in after separation", value="Unknown", source="Domain controller security log",
                 state="missing", note="Sign-in events have not been pulled yet"),
            dict(category="Activity", label="Records opened after separation", value="Unknown", source="EMR audit log", state="missing",
                 note="Depends on the vendor report"),
            dict(category="Physical", label="Building badge", value="Front desk says the badge was handed in", source="Front desk (verbal)",
                 state="unverified", note="No deactivation record from building management"),
            dict(category="Physical", label="Laptop", value=f"Returned {_day(-15)} (asset CL-LT-031)", source="Asset register",
                 observed_at=_day(-15), state="verified"),
        ],
        "checks": [
            dict(label="HR confirms the separation date in writing", description="Written confirmation from HR of the last working day.",
                 state="verified", owner=HR, updated_by=HR, updated_at=_stamp(-2, 11, 0), note="Email on file"),
            dict(label="Manager confirms the last working day", description="Rules out an agreed handover period that would explain later activity.",
                 state="unknown", owner=MANAGER),
            dict(label="Directory account is disabled", description="Confirmed by a new scan after the approved change.",
                 state="not_verified", owner=IT, updated_by="Directory scan", updated_at=_stamp(-2, 2, 5), note="Latest scan shows the account enabled"),
            dict(label="Sign-in after separation is traced to a device", description="From domain controller sign-in events.",
                 state="unknown", owner=IT),
            dict(label="EMR application access is revoked", description="Vendor access report shows the application account closed.",
                 state="unknown", owner=MANAGER),
            dict(label="Mailbox forwarding and delegation reviewed", description="No forwarding rules or delegates remain.",
                 state="unknown", owner=IT),
            dict(label="Building badge is deactivated", description="Deactivation record from building management.",
                 state="unknown", owner=HR),
            dict(label="Equipment is returned", description="Asset register shows all assigned equipment returned.",
                 state="verified", owner=IT, updated_by=IT, updated_at=_stamp(-2, 9, 30), note="Asset CL-LT-031"),
        ],
    })

    def finding_pk(fid: str, target: str) -> int | None:
        rows = [f for f in store.list_findings(target=target) if f["finding_id"] == fid]
        return rows[0]["id"] if rows else None

    def task(title: str, priority: str, status: str, assignee: str | None, due: int, detail: str = "", **links: Any) -> int:
        return store.create_task({"title": title, "detail": detail, "priority": priority, "status": status, "assignee": assignee,
                                  "due_date": _day(due), **links}, IT)

    iam04 = finding_pk("IAM-04", "twhitfield")
    t1 = task("Request approval to disable twhitfield", "Urgent", "In progress", IT, 0,
              "Raise the change request. The disable itself is done by hand after approval; this tool only shows the preview.",
              case_id=case_id, identity_sam="twhitfield", finding_id=iam04)
    task("Pull sign-in events for twhitfield since the separation date", "High", "Open", IT, 1,
         "Domain controller security log. Needed to identify the device behind the sign-in after separation.",
         case_id=case_id, identity_sam="twhitfield")
    t3 = task("Ask the EMR vendor for an access and audit report", "High", "Waiting", MANAGER, 2,
              "Covers whether the application account is closed and whether records were opened after separation.",
              case_id=case_id, identity_sam="twhitfield")
    task("Get written confirmation of the last working day from the manager", "Normal", "Open", None, -1, "",
         case_id=case_id, identity_sam="twhitfield")
    task("Confirm badge deactivation with building management", "Normal", "Open", HR, 3, "", case_id=case_id, identity_sam="twhitfield")
    task("Review amartinez membership of Clinic-IT-Support with her manager", "Urgent", "Open", IT, 1,
         "The group is nested in Domain Admins. Confirm whether any admin duty is intended.",
         identity_sam="amartinez", finding_id=finding_pk("PRV-01", "amartinez"))
    task("Confirm employment status of rpatel with HR", "High", "Open", None, -3, "No HR record and no sign-in for 210 days.",
         identity_sam="rpatel", finding_id=finding_pk("IAM-02", "rpatel"))
    task("Plan managed service account for the EMR sync with the vendor", "Normal", "Waiting", IT, 20,
         "Check AES support before any encryption change.", identity_sam="svc_emr_sync", finding_id=finding_pk("KERB-01", "svc_emr_sync"))
    task("Assign refresher training to sokafor and dreyes", "Normal", "In progress", HR, 5, "", finding_id=finding_pk("TRN-01", "dreyes"))
    task("Decide whether the intake kiosk needs a directory account", "Normal", "Open", IT, 7, "",
         identity_sam="kiosk_intake", finding_id=finding_pk("PWD-02", "kiosk_intake"))
    task("Get the contract end date for the billing contractor", "Low", "Done", MANAGER, -6, "Needed before an account end date can be approved.", identity_sam="ctr_billing",
         finding_id=finding_pk("PWD-01", "ctr_billing"))
    store.add_comment(t1, IT, "Change request drafted. Waiting for the practice owner to approve.")
    store.add_comment(t3, MANAGER, "Vendor support ticket opened. They quote two business days.")
    if iam04:
        store.update_finding_status(iam04, "In review", f"Tracked in {CASE_KEY}")
    store.audit("system", "System", "DEMO_SEEDED", "Synthetic demonstration data loaded")
    store.set_meta("seeded", now_iso())
    store.set_meta("seed_date", datetime.date.today().isoformat())
    store.set_meta("data_mode", "synthetic")
