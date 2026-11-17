"""SQLite storage for the AD-Sentinel application.

Everything the application lets people change (tasks, comments, finding status,
case verification checks) lives here. Nothing in this module talks to Active Directory.
"""
from __future__ import annotations

import contextlib
import datetime
import json
import sqlite3
from pathlib import Path
from typing import Any, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scanned_at TEXT NOT NULL, imported_at TEXT NOT NULL, domain TEXT NOT NULL, source TEXT NOT NULL,
    is_synthetic INTEGER NOT NULL DEFAULT 0,
    score INTEGER, grade TEXT NOT NULL, coverage TEXT NOT NULL, coverage_notes TEXT NOT NULL DEFAULT '[]',
    max_risk INTEGER, avg_risk REAL, total_users INTEGER NOT NULL DEFAULT 0, enabled_users INTEGER NOT NULL DEFAULT 0,
    finding_count INTEGER NOT NULL DEFAULT 0, modules TEXT NOT NULL DEFAULT '[]', backup_gate TEXT NOT NULL DEFAULT '{}',
    warnings TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS identities (
    sam TEXT PRIMARY KEY COLLATE NOCASE,
    display_name TEXT NOT NULL, title TEXT, department TEXT, email TEXT,
    account_type TEXT NOT NULL DEFAULT 'Workforce', enabled INTEGER NOT NULL DEFAULT 1,
    privileged INTEGER NOT NULL DEFAULT 0, hr_status TEXT NOT NULL DEFAULT 'Unknown',
    hr_separation_date TEXT, manager TEXT, last_logon TEXT, password_last_set TEXT, created TEXT,
    groups TEXT NOT NULL DEFAULT '[]', updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fkey TEXT NOT NULL UNIQUE,
    finding_id TEXT NOT NULL, title TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL,
    target TEXT NOT NULL COLLATE NOCASE,
    likelihood INTEGER, impact INTEGER, risk_score INTEGER, risk_rating TEXT, risk_estimated INTEGER NOT NULL DEFAULT 0,
    stride TEXT, cia TEXT, description TEXT, rationale TEXT, hipaa TEXT, pcidss TEXT, recommendation TEXT,
    status TEXT NOT NULL DEFAULT 'Open', status_note TEXT,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, scan_id INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sam TEXT NOT NULL COLLATE NOCASE, occurred_at TEXT NOT NULL, kind TEXT NOT NULL,
    title TEXT NOT NULL, detail TEXT, source TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL, detail TEXT, priority TEXT NOT NULL DEFAULT 'Normal', status TEXT NOT NULL DEFAULT 'Open',
    assignee TEXT, due_date TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, created_by TEXT NOT NULL,
    finding_id INTEGER REFERENCES findings(id), identity_sam TEXT COLLATE NOCASE, case_id INTEGER REFERENCES cases(id)
);
CREATE TABLE IF NOT EXISTS task_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    author TEXT NOT NULL, created_at TEXT NOT NULL, body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_key TEXT NOT NULL UNIQUE, title TEXT NOT NULL, subject_sam TEXT NOT NULL COLLATE NOCASE,
    status TEXT NOT NULL DEFAULT 'Open', opened_at TEXT NOT NULL, opened_by TEXT NOT NULL,
    summary TEXT, hr_separation_date TEXT, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS case_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    ref TEXT NOT NULL, category TEXT NOT NULL, label TEXT NOT NULL, value TEXT NOT NULL,
    source TEXT NOT NULL, observed_at TEXT, state TEXT NOT NULL, note TEXT
);
CREATE TABLE IF NOT EXISTS case_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    ref TEXT NOT NULL, label TEXT NOT NULL, description TEXT, state TEXT NOT NULL DEFAULT 'unknown',
    required INTEGER NOT NULL DEFAULT 1, owner TEXT, updated_by TEXT, updated_at TEXT, note TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL, actor TEXT NOT NULL, role TEXT NOT NULL, action TEXT NOT NULL, detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);
CREATE INDEX IF NOT EXISTS idx_events_sam ON events(sam, occurred_at);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
"""

SEVERITY_ORDER = "CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END"
PRIORITY_ORDER = "CASE priority WHEN 'Urgent' THEN 0 WHEN 'High' THEN 1 WHEN 'Normal' THEN 2 ELSE 3 END"


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def today() -> str:
    return datetime.date.today().isoformat()


def _like(term: str) -> str:
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


class Store:
    """Thin data-access layer. One short-lived connection per operation keeps it thread-safe."""

    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.tx() as conn:
            conn.executescript(SCHEMA)

    @contextlib.contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _rows(cursor: sqlite3.Cursor) -> list[dict[str, Any]]:
        return [dict(row) for row in cursor.fetchall()]

    # ------------------------------------------------------------------ meta / audit
    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self.tx() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self.tx() as conn:
            conn.execute("INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                         (key, value))

    def audit(self, actor: str, role: str, action: str, detail: str = "") -> None:
        with self.tx() as conn:
            conn.execute("INSERT INTO audit_log(at, actor, role, action, detail) VALUES(?,?,?,?,?)",
                         (now_iso(), actor, role, action, detail[:500]))

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.tx() as conn:
            return self._rows(conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)))

    # ------------------------------------------------------------------ scans
    def save_scan(self, normalized: dict[str, Any], source: str) -> int:
        """Store a normalized assessment. Finding status set by people is preserved."""
        scan, findings, identities = normalized["scan"], normalized["findings"], normalized["identities"]
        stamp = now_iso()
        with self.tx() as conn:
            cursor = conn.execute(
                """INSERT INTO scans(scanned_at, imported_at, domain, source, is_synthetic, score, grade, coverage,
                   coverage_notes, max_risk, avg_risk, total_users, enabled_users, finding_count, modules, backup_gate, warnings)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (scan["scanned_at"], stamp, scan["domain"], source, int(scan["is_synthetic"]), scan["score"], scan["grade"],
                 scan["coverage"], json.dumps(scan["coverage_notes"]), scan["max_risk"], scan["avg_risk"],
                 scan["total_users"], scan["enabled_users"], len(findings), json.dumps(scan["modules"]),
                 json.dumps(scan["backup_gate"]), json.dumps(normalized.get("warnings", []))))
            scan_id = int(cursor.lastrowid)
            conn.execute("UPDATE findings SET active = 0")
            for f in findings:
                fkey = f"{f['finding_id']}|{f['target'].lower()}"
                conn.execute(
                    """INSERT INTO findings(fkey, finding_id, title, category, severity, target, likelihood, impact,
                       risk_score, risk_rating, risk_estimated, stride, cia, description, rationale, hipaa, pcidss,
                       recommendation, first_seen, last_seen, scan_id, active)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)
                       ON CONFLICT(fkey) DO UPDATE SET title=excluded.title, category=excluded.category,
                       severity=excluded.severity, likelihood=excluded.likelihood, impact=excluded.impact,
                       risk_score=excluded.risk_score, risk_rating=excluded.risk_rating,
                       risk_estimated=excluded.risk_estimated, stride=excluded.stride, cia=excluded.cia,
                       description=excluded.description, rationale=excluded.rationale, hipaa=excluded.hipaa,
                       pcidss=excluded.pcidss, recommendation=excluded.recommendation, last_seen=excluded.last_seen,
                       scan_id=excluded.scan_id, active=1""",
                    (fkey, f["finding_id"], f["title"], f["category"], f["severity"], f["target"], f["likelihood"],
                     f["impact"], f["risk_score"], f["risk_rating"], int(f["risk_estimated"]), f["stride"], f["cia"],
                     f["description"], f["rationale"], f["hipaa"], f["pcidss"], f["recommendation"],
                     scan["scanned_at"], scan["scanned_at"], scan_id))
            for person in identities:
                conn.execute(
                    """INSERT INTO identities(sam, display_name, title, department, email, account_type, enabled,
                       privileged, hr_status, last_logon, password_last_set, created, groups, updated_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(sam) DO UPDATE SET display_name=excluded.display_name, title=excluded.title,
                       department=excluded.department, email=excluded.email, account_type=excluded.account_type,
                       enabled=excluded.enabled, privileged=excluded.privileged, hr_status=excluded.hr_status,
                       last_logon=excluded.last_logon, password_last_set=excluded.password_last_set,
                       created=excluded.created, groups=excluded.groups, updated_at=excluded.updated_at""",
                    (person["sam"], person["display_name"], person["title"], person["department"], person["email"],
                     person["account_type"], int(person["enabled"]), int(person["privileged"]), person["hr_status"],
                     person["last_logon"], person["password_last_set"], person["created"],
                     json.dumps(person["groups"]), stamp))
        return scan_id

    @staticmethod
    def _scan_row(row: dict[str, Any]) -> dict[str, Any]:
        for key in ("coverage_notes", "modules", "backup_gate", "warnings"):
            row[key] = json.loads(row[key])
        row["is_synthetic"] = bool(row["is_synthetic"])
        return row

    def latest_scan(self) -> dict[str, Any] | None:
        with self.tx() as conn:
            row = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        return self._scan_row(dict(row)) if row else None

    def scan_trend(self, limit: int = 12) -> list[dict[str, Any]]:
        with self.tx() as conn:
            rows = self._rows(conn.execute(
                "SELECT id, scanned_at, score, grade, coverage, finding_count, max_risk FROM scans ORDER BY id DESC LIMIT ?",
                (limit,)))
        return list(reversed(rows))

    # ------------------------------------------------------------------ findings
    def list_findings(self, q: str = "", severity: str = "", category: str = "", status: str = "",
                      target: str = "", include_inactive: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM findings WHERE 1=1"
        args: list[Any] = []
        if not include_inactive:
            sql += " AND active = 1"
        if q:
            sql += (" AND (finding_id LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\'"
                    " OR description LIKE ? ESCAPE '\\')")
            args += [_like(q)] * 4
        for column, value in (("severity", severity), ("category", category), ("status", status), ("target", target)):
            if value:
                sql += f" AND {column} = ?"
                args.append(value)
        sql += f" ORDER BY {SEVERITY_ORDER}, COALESCE(risk_score, 0) DESC, finding_id, target"
        with self.tx() as conn:
            return self._rows(conn.execute(sql, args))

    def get_finding(self, finding_pk: int) -> dict[str, Any] | None:
        with self.tx() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_pk,)).fetchone()
            if not row:
                return None
            finding = dict(row)
            finding["tasks"] = self._rows(conn.execute(
                "SELECT id, title, status, priority, assignee, due_date FROM tasks WHERE finding_id = ? ORDER BY id", (finding_pk,)))
        return finding

    def update_finding_status(self, finding_pk: int, status: str, note: str | None) -> bool:
        with self.tx() as conn:
            cursor = conn.execute("UPDATE findings SET status = ?, status_note = ? WHERE id = ?", (status, note, finding_pk))
            return cursor.rowcount == 1

    # ------------------------------------------------------------------ identities
    def list_identities(self, q: str = "", account_type: str = "", flag: str = "") -> list[dict[str, Any]]:
        sql = """SELECT i.*, (SELECT COUNT(*) FROM findings f WHERE f.target = i.sam AND f.active = 1 AND f.status != 'Resolved') AS open_findings,
                 (SELECT MAX(COALESCE(f.risk_score, 0)) FROM findings f WHERE f.target = i.sam AND f.active = 1 AND f.status != 'Resolved') AS top_risk,
                 (SELECT COUNT(*) FROM cases c WHERE c.subject_sam = i.sam AND c.status != 'Closed') AS open_cases
                 FROM identities i WHERE 1=1"""
        args: list[Any] = []
        if q:
            sql += (" AND (i.sam LIKE ? ESCAPE '\\' OR i.display_name LIKE ? ESCAPE '\\' OR i.title LIKE ? ESCAPE '\\'"
                    " OR i.department LIKE ? ESCAPE '\\')")
            args += [_like(q)] * 4
        if account_type:
            sql += " AND i.account_type = ?"
            args.append(account_type)
        if flag == "privileged":
            sql += " AND i.privileged = 1"
        elif flag == "disabled":
            sql += " AND i.enabled = 0"
        elif flag == "separated":
            sql += " AND i.hr_status = 'Separated'"
        elif flag == "at_risk":
            sql += " AND EXISTS (SELECT 1 FROM findings f WHERE f.target = i.sam AND f.active = 1 AND f.status != 'Resolved')"
        sql += " ORDER BY COALESCE(top_risk, 0) DESC, i.display_name"
        with self.tx() as conn:
            rows = self._rows(conn.execute(sql, args))
        for row in rows:
            row["groups"] = json.loads(row["groups"])
            row["enabled"], row["privileged"] = bool(row["enabled"]), bool(row["privileged"])
        return rows

    def get_identity(self, sam: str) -> dict[str, Any] | None:
        with self.tx() as conn:
            row = conn.execute("SELECT * FROM identities WHERE sam = ?", (sam,)).fetchone()
            if not row:
                return None
            person = dict(row)
            person["groups"] = json.loads(person["groups"])
            person["enabled"], person["privileged"] = bool(person["enabled"]), bool(person["privileged"])
            person["findings"] = self._rows(conn.execute(
                f"SELECT * FROM findings WHERE target = ? AND active = 1 ORDER BY {SEVERITY_ORDER}", (sam,)))
            person["events"] = self._rows(conn.execute(
                "SELECT * FROM events WHERE sam = ? ORDER BY occurred_at DESC, id DESC", (sam,)))
            person["tasks"] = self._rows(conn.execute(
                "SELECT id, title, status, priority, assignee, due_date FROM tasks WHERE identity_sam = ? ORDER BY id DESC", (sam,)))
            person["cases"] = self._rows(conn.execute(
                "SELECT id, case_key, title, status FROM cases WHERE subject_sam = ?", (sam,)))
        for event in person["events"]:
            event["verified"] = bool(event["verified"])
        return person

    def upsert_identity_details(self, sam: str, **fields: Any) -> None:
        allowed = {"hr_status", "hr_separation_date", "manager"}
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            return
        with self.tx() as conn:
            conn.execute(f"UPDATE identities SET {', '.join(k + ' = ?' for k in updates)} WHERE sam = ?",
                         [*updates.values(), sam])

    def add_event(self, sam: str, occurred_at: str, kind: str, title: str, detail: str, source: str, verified: bool) -> None:
        with self.tx() as conn:
            conn.execute("INSERT INTO events(sam, occurred_at, kind, title, detail, source, verified) VALUES(?,?,?,?,?,?,?)",
                         (sam, occurred_at, kind, title, detail, source, int(verified)))

    # ------------------------------------------------------------------ tasks
    def list_tasks(self, q: str = "", status: str = "", priority: str = "", assignee: str = "",
                   overdue: bool = False, case_id: int | None = None) -> list[dict[str, Any]]:
        sql = """SELECT t.*, c.case_key, f.finding_id AS finding_code,
                 (SELECT COUNT(*) FROM task_comments tc WHERE tc.task_id = t.id) AS comment_count
                 FROM tasks t LEFT JOIN cases c ON c.id = t.case_id LEFT JOIN findings f ON f.id = t.finding_id WHERE 1=1"""
        args: list[Any] = []
        if q:
            sql += " AND (t.title LIKE ? ESCAPE '\\' OR t.detail LIKE ? ESCAPE '\\' OR t.identity_sam LIKE ? ESCAPE '\\')"
            args += [_like(q)] * 3
        if status == "active":
            sql += " AND t.status != 'Done'"
        elif status:
            sql += " AND t.status = ?"
            args.append(status)
        if priority:
            sql += " AND t.priority = ?"
            args.append(priority)
        if assignee == "unassigned":
            sql += " AND (t.assignee IS NULL OR t.assignee = '')"
        elif assignee:
            sql += " AND t.assignee = ?"
            args.append(assignee)
        if overdue:
            sql += " AND t.status != 'Done' AND t.due_date IS NOT NULL AND t.due_date < ?"
            args.append(today())
        if case_id is not None:
            sql += " AND t.case_id = ?"
            args.append(case_id)
        sql += f" ORDER BY (t.status = 'Done'), {PRIORITY_ORDER.replace('priority', 't.priority')}, COALESCE(t.due_date, '9999'), t.id"
        with self.tx() as conn:
            rows = self._rows(conn.execute(sql, args))
        for row in rows:
            row["overdue"] = bool(row["due_date"] and row["status"] != "Done" and row["due_date"] < today())
        return rows

    def get_task(self, task_id: int) -> dict[str, Any] | None:
        rows = [t for t in self.list_tasks() if t["id"] == task_id]
        if not rows:
            return None
        task = rows[0]
        with self.tx() as conn:
            task["comments"] = self._rows(conn.execute(
                "SELECT * FROM task_comments WHERE task_id = ? ORDER BY id", (task_id,)))
        return task

    def create_task(self, data: dict[str, Any], created_by: str) -> int:
        stamp = now_iso()
        with self.tx() as conn:
            cursor = conn.execute(
                """INSERT INTO tasks(title, detail, priority, status, assignee, due_date, created_at, updated_at, created_by,
                   finding_id, identity_sam, case_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (data["title"], data.get("detail"), data.get("priority", "Normal"), data.get("status", "Open"),
                 data.get("assignee"), data.get("due_date"), stamp, stamp, created_by,
                 data.get("finding_id"), data.get("identity_sam"), data.get("case_id")))
            return int(cursor.lastrowid)

    def update_task(self, task_id: int, changes: dict[str, Any]) -> bool:
        allowed = {"title", "detail", "priority", "status", "assignee", "due_date"}
        updates = {k: v for k, v in changes.items() if k in allowed}
        if not updates:
            return False
        updates["updated_at"] = now_iso()
        with self.tx() as conn:
            cursor = conn.execute(f"UPDATE tasks SET {', '.join(k + ' = ?' for k in updates)} WHERE id = ?",
                                  [*updates.values(), task_id])
            return cursor.rowcount == 1

    def add_comment(self, task_id: int, author: str, body: str) -> bool:
        with self.tx() as conn:
            if not conn.execute("SELECT 1 FROM tasks WHERE id = ?", (task_id,)).fetchone():
                return False
            conn.execute("INSERT INTO task_comments(task_id, author, created_at, body) VALUES(?,?,?,?)",
                         (task_id, author, now_iso(), body))
            conn.execute("UPDATE tasks SET updated_at = ? WHERE id = ?", (now_iso(), task_id))
        return True

    def assignees(self) -> list[str]:
        with self.tx() as conn:
            rows = conn.execute("SELECT DISTINCT assignee FROM tasks WHERE assignee IS NOT NULL AND assignee != '' ORDER BY 1").fetchall()
        return [r["assignee"] for r in rows]

    # ------------------------------------------------------------------ cases
    def create_case(self, data: dict[str, Any]) -> int:
        stamp = now_iso()
        with self.tx() as conn:
            cursor = conn.execute(
                """INSERT INTO cases(case_key, title, subject_sam, status, opened_at, opened_by, summary, hr_separation_date, updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (data["case_key"], data["title"], data["subject_sam"], data.get("status", "Open"),
                 data.get("opened_at", stamp), data["opened_by"], data.get("summary"), data.get("hr_separation_date"), stamp))
            case_id = int(cursor.lastrowid)
            for index, ev in enumerate(data.get("evidence", []), start=1):
                conn.execute(
                    """INSERT INTO case_evidence(case_id, ref, category, label, value, source, observed_at, state, note)
                       VALUES(?,?,?,?,?,?,?,?,?)""",
                    (case_id, f"E{index}", ev["category"], ev["label"], ev["value"], ev["source"],
                     ev.get("observed_at"), ev["state"], ev.get("note")))
            for index, check in enumerate(data.get("checks", []), start=1):
                conn.execute(
                    """INSERT INTO case_checks(case_id, ref, label, description, state, required, owner, updated_by, updated_at, note)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (case_id, f"C{index}", check["label"], check.get("description"), check.get("state", "unknown"),
                     int(check.get("required", True)), check.get("owner"), check.get("updated_by"),
                     check.get("updated_at"), check.get("note")))
        return case_id

    def list_cases(self) -> list[dict[str, Any]]:
        with self.tx() as conn:
            rows = self._rows(conn.execute(
                """SELECT c.*, i.display_name AS subject_name, i.title AS subject_title,
                   (SELECT COUNT(*) FROM case_checks k WHERE k.case_id = c.id AND k.required = 1 AND k.state != 'verified') AS open_checks,
                   (SELECT COUNT(*) FROM tasks t WHERE t.case_id = c.id AND t.status != 'Done') AS open_tasks
                   FROM cases c LEFT JOIN identities i ON i.sam = c.subject_sam ORDER BY c.id DESC"""))
        return rows

    def get_case(self, case_id: int) -> dict[str, Any] | None:
        with self.tx() as conn:
            row = conn.execute(
                """SELECT c.*, i.display_name AS subject_name, i.title AS subject_title, i.department AS subject_department,
                   i.enabled AS subject_enabled, i.manager AS subject_manager
                   FROM cases c LEFT JOIN identities i ON i.sam = c.subject_sam WHERE c.id = ?""", (case_id,)).fetchone()
            if not row:
                return None
            case = dict(row)
            case["evidence"] = self._rows(conn.execute("SELECT * FROM case_evidence WHERE case_id = ? ORDER BY id", (case_id,)))
            case["checks"] = self._rows(conn.execute("SELECT * FROM case_checks WHERE case_id = ? ORDER BY id", (case_id,)))
            case["findings"] = self._rows(conn.execute(
                f"SELECT * FROM findings WHERE target = ? AND active = 1 ORDER BY {SEVERITY_ORDER}", (case["subject_sam"],)))
            case["timeline"] = self._rows(conn.execute(
                "SELECT * FROM events WHERE sam = ? ORDER BY occurred_at, id", (case["subject_sam"],)))
        case["subject_enabled"] = bool(case["subject_enabled"]) if case["subject_enabled"] is not None else None
        for check in case["checks"]:
            check["required"] = bool(check["required"])
        for event in case["timeline"]:
            event["verified"] = bool(event["verified"])
        case["tasks"] = self.list_tasks(case_id=case_id)
        case["alerts"] = build_case_alerts(case)
        return case

    def update_check(self, case_id: int, check_id: int, state: str, note: str | None, actor: str) -> bool:
        with self.tx() as conn:
            cursor = conn.execute(
                "UPDATE case_checks SET state = ?, note = ?, updated_by = ?, updated_at = ? WHERE id = ? AND case_id = ?",
                (state, note, actor, now_iso(), check_id, case_id))
            if cursor.rowcount == 1:
                conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now_iso(), case_id))
            return cursor.rowcount == 1

    # ------------------------------------------------------------------ search / overview
    def search(self, q: str) -> dict[str, list[dict[str, Any]]]:
        if len(q) < 2:
            return {"identities": [], "findings": [], "tasks": [], "cases": []}
        like = _like(q)
        with self.tx() as conn:
            return {
                "identities": self._rows(conn.execute(
                    "SELECT sam, display_name, title FROM identities WHERE sam LIKE ? ESCAPE '\\' OR display_name LIKE ? ESCAPE '\\' LIMIT 6",
                    (like, like))),
                "findings": self._rows(conn.execute(
                    "SELECT id, finding_id, title, target, severity FROM findings WHERE active = 1 AND (finding_id LIKE ? ESCAPE '\\' "
                    "OR title LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\') LIMIT 6", (like, like, like))),
                "tasks": self._rows(conn.execute(
                    "SELECT id, title, status FROM tasks WHERE title LIKE ? ESCAPE '\\' LIMIT 6", (like,))),
                "cases": self._rows(conn.execute(
                    "SELECT id, case_key, title FROM cases WHERE case_key LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' "
                    "OR subject_sam LIKE ? ESCAPE '\\' LIMIT 6", (like, like, like))),
            }

    def overview(self) -> dict[str, Any]:
        scan = self.latest_scan()
        with self.tx() as conn:
            severity = {r["severity"]: r["n"] for r in conn.execute(
                "SELECT severity, COUNT(*) AS n FROM findings WHERE active = 1 AND status != 'Resolved' GROUP BY severity")}
            categories = self._rows(conn.execute(
                "SELECT category, COUNT(*) AS n FROM findings WHERE active = 1 AND status != 'Resolved' GROUP BY category ORDER BY n DESC, category"))
            people = dict(conn.execute(
                """SELECT COUNT(*) AS total, COALESCE(SUM(enabled), 0) AS enabled, COALESCE(SUM(privileged), 0) AS privileged,
                   COALESCE(SUM(hr_status = 'Separated' AND enabled = 1), 0) AS separated_enabled FROM identities""").fetchone())
            queue = dict(conn.execute(
                """SELECT COALESCE(SUM(status != 'Done'), 0) AS open, COALESCE(SUM(status = 'Done'), 0) AS done,
                   COALESCE(SUM(status != 'Done' AND due_date IS NOT NULL AND due_date < ?), 0) AS overdue,
                   COALESCE(SUM(status != 'Done' AND (assignee IS NULL OR assignee = '')), 0) AS unassigned FROM tasks""",
                (today(),)).fetchone())
            top = self._rows(conn.execute(
                f"""SELECT id, finding_id, title, target, severity, risk_score, status FROM findings
                    WHERE active = 1 AND status != 'Resolved' ORDER BY {SEVERITY_ORDER}, COALESCE(risk_score, 0) DESC LIMIT 5"""))
        return {
            "scan": scan,
            "severity": {name: severity.get(name, 0) for name in ("Critical", "High", "Medium", "Low")},
            "categories": categories,
            "identities": people,
            "queue": queue,
            "top_findings": top,
            "trend": self.scan_trend(),
            "cases": [c for c in self.list_cases() if c["status"] != "Closed"],
        }


def build_case_alerts(case: dict[str, Any]) -> list[dict[str, str]]:
    """Derive alerts from the evidence and checklist. Nothing here is free text or guessed."""
    alerts: list[dict[str, str]] = []
    for ev in case["evidence"]:
        if ev["state"] == "conflict":
            alerts.append({"level": "critical", "ref": ev["ref"], "title": f"Conflicting evidence: {ev['label']}",
                           "detail": ev.get("note") or ev["value"]})
    for check in case["checks"]:
        if check["required"] and check["state"] != "verified":
            label = "Not verified" if check["state"] == "not_verified" else "Verification missing"
            alerts.append({"level": "warning", "ref": check["ref"], "title": f"{label}: {check['label']}",
                           "detail": check.get("description") or ""})
    for ev in case["evidence"]:
        if ev["state"] == "missing":
            alerts.append({"level": "info", "ref": ev["ref"], "title": f"No evidence on file: {ev['label']}",
                           "detail": ev.get("note") or ""})
    return alerts
