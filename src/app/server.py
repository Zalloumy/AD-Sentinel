"""AD-Sentinel application server (standard library only).

* Binds to loopback only and rejects requests whose Host header is not loopback.
* Reuses the existing portal's credential store (salted PBKDF2) and signed session tokens.
* Two roles: Admin (can manage tasks, findings status, case checks) and Auditor (read-only).
* Every state-changing request needs a valid session AND a matching X-CSRF-Token header.
* Nothing in this server reads from or writes to Active Directory. The only "import" is a
  JSON file previously written by the read-only PowerShell assessment.
"""
from __future__ import annotations

import datetime
import hmac
import http.cookies
import json
import mimetypes
import os
import re
import secrets
import socket
import urllib.error
import urllib.request
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

SRC_DIR = Path(__file__).resolve().parent.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from portal.sentinel_portal import CredentialStore, PortalConfigurationError, SessionManager  # noqa: E402

from . import ai_analyst, demo_data, ingest, reports, schemas  # noqa: E402
from .db import Store  # noqa: E402

STATIC_DIR = Path(__file__).resolve().parent / "static"
COOKIE_NAME = "sentinel_app_session"
MAX_BODY = 64 * 1024
LOOPBACK_NAMES = {"127.0.0.1", "localhost"}
APP_VERSION = "3.0.0"
_CSP_BASE = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
             "font-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'self'; ")
CSP = _CSP_BASE + "frame-ancestors 'none'"
# Report print views may be shown inside the application's own Reports screen, and nowhere else.
CSP_SAME_ORIGIN_FRAME = _CSP_BASE + "frame-ancestors 'self'"
CONTENT_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
                 ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".json": "application/json; charset=utf-8"}


class HttpError(Exception):
    def __init__(self, status: int, message: str, fields: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.status, self.message, self.fields = status, message, fields


class LoginThrottle:
    """Five failed sign-ins for one username within five minutes locks it for one minute."""

    MAX_TRACKED = 1000

    def __init__(self, limit: int = 5, window: int = 300, lockout: int = 60) -> None:
        self.limit, self.window, self.lockout = limit, window, lockout
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def locked(self, username: str) -> bool:
        now = time.time()
        with self._lock:
            recent = [t for t in self._failures.get(username.lower(), []) if now - t < self.window]
            self._failures[username.lower()] = recent
            return len(recent) >= self.limit and now - recent[-1] < self.lockout

    def fail(self, username: str) -> None:
        now = time.time()
        with self._lock:
            if len(self._failures) > self.MAX_TRACKED:  # keep memory bounded under username spraying
                self._failures = {k: v for k, v in self._failures.items() if v and now - v[-1] < self.window}
            self._failures.setdefault(username.lower(), []).append(now)

    def clear(self, username: str) -> None:
        with self._lock:
            self._failures.pop(username.lower(), None)


class AppContext:
    """Everything a request handler needs. Built once at startup."""

    def __init__(self, store: Store, credentials: CredentialStore | None, config: dict[str, Any], demo: bool,
                 assessment_path: Path | None, port: int) -> None:
        self.store = store
        self.credentials = credentials
        self.config = config
        self.demo = demo
        self.assessment_path = assessment_path
        self.port = port
        self.sessions = SessionManager()
        self.throttle = LoginThrottle()
        self.demo_tokens = {secrets.token_urlsafe(24): ("demo.admin", "Admin"),
                            secrets.token_urlsafe(24): ("demo.auditor", "Auditor")} if demo else {}
        self.ai_config = dict(config.get("LocalAI") or {})
        self.startup_note = ""
        self._ai_status: tuple[float, dict[str, Any]] | None = None
        self._ai_lock = threading.Lock()

    def ai_status(self) -> dict[str, Any]:
        """Is the optional local model reachable? Cached for 20 seconds; loopback only."""
        model = str(self.ai_config.get("Model", ""))
        if not self.ai_config.get("Enabled"):
            return {"state": "off", "model": model, "detail": "The local model is turned off. Built-in rules are used."}
        with self._ai_lock:
            if self._ai_status and time.time() - self._ai_status[0] < 20:
                return self._ai_status[1]
        endpoint = str(self.ai_config.get("OllamaEndpoint", "http://127.0.0.1:11434/api/generate"))
        parts = urllib.parse.urlsplit(endpoint)
        result: dict[str, Any]
        if (parts.hostname or "").lower() not in ai_analyst.LOOPBACK_HOSTS:
            result = {"state": "blocked", "model": model, "detail": "The configured AI endpoint is not on this computer, so it will not be used."}
        else:
            tags_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, "/api/tags", "", ""))
            try:
                with urllib.request.urlopen(tags_url, timeout=1.5) as response:  # noqa: S310 - loopback only, checked above
                    names = [str(m.get("name", "")) for m in json.loads(response.read(500_000).decode("utf-8")).get("models", [])]
                if model in names or (":" not in model and f"{model}:latest" in names):
                    result = {"state": "ready", "model": model, "detail": f"Ollama is running with {model}."}
                else:
                    result = {"state": "missing_model", "model": model,
                              "detail": f"Ollama is running but {model} is not installed. Run: ollama pull {model}"}
            except (urllib.error.URLError, OSError, ValueError, TimeoutError):
                result = {"state": "unavailable", "model": model, "detail": "Ollama is not running on this computer. Built-in rules are used."}
        with self._ai_lock:
            self._ai_status = (time.time(), result)
        return result


class AppServer(ThreadingHTTPServer):
    # On Windows SO_REUSEADDR lets a second process bind the same port, so it is not used there;
    # SO_EXCLUSIVEADDRUSE is set instead (see server_bind).
    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def __init__(self, context: AppContext, host: str = "127.0.0.1") -> None:
        if host not in LOOPBACK_NAMES:
            raise PortalConfigurationError("The application only binds to the loopback interface.")
        self.context = context
        super().__init__(("127.0.0.1", context.port), AppHandler)
        context.port = self.server_address[1]

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


Route = tuple[str, "re.Pattern[str]", Callable[..., Any], str]
ROUTES: list[Route] = []


def route(method: str, pattern: str, access: str = "read") -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """access: 'public', 'read' (any signed-in role), 'write' (Admin + CSRF), 'post' (any role + CSRF), 'admin' (Admin, read)."""
    def register(func: Callable[..., Any]) -> Callable[..., Any]:
        ROUTES.append((method, re.compile(f"^{pattern}$"), func, access))
        return func
    return register


class AppHandler(BaseHTTPRequestHandler):
    server_version = "AD-Sentinel-App/3.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    @property
    def ctx(self) -> AppContext:
        return self.server.context  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - silence default stderr logging
        return

    # ---------------------------------------------------------------- response helpers
    def _send(self, status: int, body: bytes, content_type: str, extra: dict[str, str] | None = None,
              same_origin_frame: bool = False) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP_SAME_ORIGIN_FRAME if same_origin_frame else CSP)
        self.send_header("X-Frame-Options", "SAMEORIGIN" if same_origin_frame else "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, payload: Any, status: int = 200, extra: dict[str, str] | None = None) -> None:
        self._send(status, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8", extra)

    def redirect(self, location: str, extra: dict[str, str] | None = None) -> None:
        self._send(303, b"", "text/plain; charset=utf-8", {"Location": location, **(extra or {})})

    # ---------------------------------------------------------------- request helpers
    def _session(self) -> tuple[bool, str, str, str]:
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return False, "anonymous", "None", ""
        morsel = jar.get(COOKIE_NAME)
        return self.ctx.sessions.verify_session(morsel.value) if morsel else (False, "anonymous", "None", "")

    def _cookie(self, token: str, max_age: int = 3600) -> str:
        return f"{COOKIE_NAME}={token}; HttpOnly; Path=/; SameSite=Strict; Max-Age={max_age}"

    def read_json(self) -> Any:
        if "application/json" not in (self.headers.get("Content-Type") or "").lower():
            raise HttpError(415, "Send JSON with Content-Type: application/json.")
        if not self._raw_body:
            raise HttpError(400, "Request body is missing.")
        try:
            return json.loads(self._raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HttpError(400, "Request body is not valid JSON.") from exc

    def _read_body(self) -> None:
        """Always consume the request body so an unread body can never be parsed as the next request."""
        self._raw_body = b""
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError as exc:
            raise HttpError(400, "Invalid Content-Length.") from exc
        if length < 0 or length > MAX_BODY:
            raise HttpError(413, "Request body is too large.")
        if length:
            self._raw_body = self.rfile.read(length)

    def query(self) -> dict[str, str]:
        raw = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=False)
        return {key: values[0].strip()[:200] for key, values in raw.items()}

    def audit(self, action: str, detail: str = "") -> None:
        self.ctx.store.audit(self.user, self.role, action, detail)

    # ---------------------------------------------------------------- dispatch
    def _dispatch(self) -> None:
        self.user, self.role, self.csrf, self._raw_body = "anonymous", "None", "", b""
        try:
            self._read_body()
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
            if host not in LOOPBACK_NAMES:
                raise HttpError(400, "This application only answers on the local machine.")
            path = urllib.parse.urlsplit(self.path).path
            if ".." in path or "\\" in path or "%" in path or "\x00" in path:
                raise HttpError(400, "Invalid path.")
            method = "GET" if self.command == "HEAD" else self.command
            for route_method, pattern, func, access in ROUTES:
                match = pattern.match(path)
                if not match or route_method != method:
                    continue
                if access != "public":
                    valid, self.user, self.role, self.csrf = self._session()
                    if not valid:
                        if path.startswith("/api/"):
                            raise HttpError(401, "Sign in to continue.")
                        self.redirect("/login")
                        return
                    if access in ("write", "post"):
                        supplied = (self.headers.get("X-CSRF-Token") or "").strip()
                        if not supplied or not hmac.compare_digest(supplied, self.csrf):
                            self.audit("CSRF_REJECTED", path)
                            raise HttpError(403, "Security token missing or expired. Reload the page.")
                    if access in ("write", "admin") and self.role != "Admin":
                        self.audit("RBAC_DENIED", f"{method} {path}")
                        raise HttpError(403, "Your role is read-only. An administrator can make this change.")
                func(self, *match.groups())
                return
            known_path = any(p.match(path) for _, p, _, _ in ROUTES)
            raise HttpError(405 if known_path else 404, "Method not allowed." if known_path else "Not found.")
        except HttpError as err:
            self.close_connection = True
            payload: dict[str, Any] = {"error": err.message}
            if err.fields:
                payload["fields"] = err.fields
            self.send_json(payload, err.status)
        except schemas.ValidationError as err:
            self.send_json({"error": "Some fields need attention.", "fields": err.errors}, 422)
        except (ingest.IngestError, ai_analyst.AnalystError) as err:
            self.send_json({"error": str(err)}, 404 if isinstance(err, ai_analyst.AnalystError) else 422)
        except BrokenPipeError:
            pass
        except Exception as err:  # noqa: BLE001 - last-resort guard; details stay server-side
            sys.stderr.write(f"[AD-Sentinel] Unhandled error on {self.command} {self.path}: {err!r}\n")
            self.send_json({"error": "Something went wrong on the server."}, 500)

    do_GET = do_HEAD = do_POST = do_PATCH = _dispatch

    def do_PUT(self) -> None:
        self.close_connection = True
        self.send_json({"error": "Method not allowed."}, 405)

    do_DELETE = do_PUT


def _int(value: str) -> int:
    return int(value)


# ---------------------------------------------------------------------------- pages and static files
def _static(handler: AppHandler, relative: str, status: int = 200) -> None:
    target = (STATIC_DIR / relative).resolve()
    if STATIC_DIR.resolve() not in target.parents or not target.is_file():
        raise HttpError(404, "Not found.")
    content_type = CONTENT_TYPES.get(target.suffix) or mimetypes.guess_type(target.name)[0] or "application/octet-stream"
    handler._send(status, target.read_bytes(), content_type)


@route("GET", "/", "read")
def page_index(h: AppHandler) -> None:
    _static(h, "index.html")


@route("GET", "/login", "public")
def page_login(h: AppHandler) -> None:
    _static(h, "login.html")


@route("GET", "/api/public-info", "public")
def api_public_info(h: AppHandler) -> None:
    h.send_json({"demo": h.ctx.demo, "password_sign_in": h.ctx.credentials is not None})


@route("GET", r"/static/([A-Za-z0-9_./-]+)", "public")
def static_file(h: AppHandler, relative: str) -> None:
    _static(h, relative)


@route("GET", "/demo-login", "public")
def demo_login(h: AppHandler) -> None:
    token = h.query().get("token", "")
    identity = next((v for k, v in h.ctx.demo_tokens.items() if hmac.compare_digest(k, token)), None)
    if not identity:
        raise HttpError(403, "Demo sign-in link is not valid for this run.")
    session, _ = h.ctx.sessions.issue_session(*identity)
    h.user, h.role = identity
    h.audit("DEMO_SIGN_IN")
    h.redirect("/", {"Set-Cookie": h._cookie(session)})


# ---------------------------------------------------------------------------- session
@route("POST", "/api/login", "public")
def api_login(h: AppHandler) -> None:
    data = schemas.validate(h.read_json(), schemas.LOGIN)
    if h.ctx.credentials is None:
        raise HttpError(403, "Password sign-in is not configured. In demo mode use the sign-in link printed in the console.")
    if h.ctx.throttle.locked(data["username"]):
        h.ctx.store.audit("unknown", "None", "SIGN_IN_LOCKED")
        raise HttpError(429, "Too many failed attempts. Wait a minute and try again.")
    ok, user, role = h.ctx.credentials.verify(data["username"], data["password"])
    if not ok:
        h.ctx.throttle.fail(data["username"])
        # Only a real account name is logged; whatever else was typed (possibly a password) is not.
        h.ctx.store.audit(user if user != "invalid_user" else "unknown", "None", "SIGN_IN_FAILED")
        raise HttpError(401, "Username or password is not correct.")
    h.ctx.throttle.clear(data["username"])
    session, _ = h.ctx.sessions.issue_session(user, role)
    h.user, h.role = user, role
    h.audit("SIGN_IN")
    h.send_json({"ok": True}, extra={"Set-Cookie": h._cookie(session)})


@route("POST", "/api/logout", "post")
def api_logout(h: AppHandler) -> None:
    jar = http.cookies.SimpleCookie(h.headers.get("Cookie", ""))
    if jar.get(COOKIE_NAME):
        h.ctx.sessions.revoke_session(jar[COOKIE_NAME].value)
    h.audit("SIGN_OUT")
    h.send_json({"ok": True}, extra={"Set-Cookie": h._cookie("", 0)})


@route("GET", "/api/session")
def api_session(h: AppHandler) -> None:
    scan = h.ctx.store.latest_scan()
    h.send_json({
        "user": h.user, "role": h.role, "csrf": h.csrf, "can_edit": h.role == "Admin", "demo": h.ctx.demo,
        "synthetic": bool(scan and scan["is_synthetic"]), "ai_enabled": bool(h.ctx.ai_config.get("Enabled")),
        "ai_model": h.ctx.ai_config.get("Model", ""),
        "ai_timeout": int(h.ctx.ai_config.get("TimeoutSeconds", 30)),
        "options": {"task_statuses": schemas.TASK_STATUSES, "task_priorities": schemas.TASK_PRIORITIES,
                    "finding_statuses": schemas.FINDING_STATUSES, "check_states": schemas.CHECK_STATES,
                    "severities": schemas.SEVERITIES,
                    "assignees": sorted(set(h.ctx.store.assignees()) | ({demo_data.IT, demo_data.MANAGER, demo_data.HR} if h.ctx.demo else set()))},
    })


# ---------------------------------------------------------------------------- read APIs
@route("GET", "/api/ai/status")
def api_ai_status(h: AppHandler) -> None:
    h.send_json(h.ctx.ai_status())


@route("GET", "/api/system")
def api_system(h: AppHandler) -> None:
    """Read-only status for the Settings screen. No paths, secrets or tokens are included."""
    ctx, scan = h.ctx, h.ctx.store.latest_scan()
    ai = ctx.ai_config
    endpoint_host = (urllib.parse.urlsplit(str(ai.get("OllamaEndpoint", "http://127.0.0.1:11434"))).hostname or "").lower()
    gate = (scan or {}).get("backup_gate") or {}
    h.send_json({
        "version": APP_VERSION, "demo": ctx.demo, "address": f"127.0.0.1:{ctx.port}",
        "python": ".".join(map(str, sys.version_info[:3])), "storage": "SQLite database on this computer",
        "sign_in": "Demo sign-in links, valid for this run only" if ctx.demo and ctx.credentials is None
                   else "Passwords stored as salted PBKDF2 hashes",
        "session_minutes": 60, "user": h.user, "role": h.role,
        "data_source": (scan or {}).get("source"), "import_available": ctx.demo or ctx.assessment_path is not None,
        "ai": {"enabled": bool(ai.get("Enabled")), "model": str(ai.get("Model", "")),
               "timeout_seconds": int(ai.get("TimeoutSeconds", 30)),
               "endpoint_local": endpoint_host in ai_analyst.LOOPBACK_HOSTS},
        "protections": [
            {"title": "Directory access is read-only",
             "detail": "The application has no code that changes Active Directory. Every fix is a preview for a person to approve and carry out."},
            {"title": "Automated fixes are disabled",
             "detail": gate.get("message") or "The backup safety check has no result yet, so it stays blocked."},
            {"title": "Local only",
             "detail": "The application answers on this computer only (127.0.0.1) and refuses requests addressed to any other host name."},
            {"title": "Changes need an administrator",
             "detail": "Auditors can read everything and change nothing. The server enforces this, and every change carries a one-time security token."},
            {"title": "AI stays on this computer",
             "detail": "The optional model must run locally. Scan data is never sent to another machine, and every AI statement is checked against the evidence."},
            {"title": "Activity is logged",
             "detail": "Sign-ins, changes, AI requests and report downloads are recorded in the activity log."},
        ],
    })


@route("GET", "/api/overview")
def api_overview(h: AppHandler) -> None:
    h.send_json(h.ctx.store.overview())


@route("GET", "/api/search")
def api_search(h: AppHandler) -> None:
    h.send_json(h.ctx.store.search(h.query().get("q", "")))


@route("GET", "/api/findings")
def api_findings(h: AppHandler) -> None:
    q = h.query()
    h.send_json({"items": h.ctx.store.list_findings(q.get("q", ""), q.get("severity", ""), q.get("category", ""), q.get("status", ""))})


@route("GET", r"/api/findings/(\d{1,9})")
def api_finding(h: AppHandler, finding_pk: str) -> None:
    finding = h.ctx.store.get_finding(_int(finding_pk))
    if not finding:
        raise HttpError(404, "Finding not found.")
    finding["identity"] = h.ctx.store.get_identity(finding["target"])
    h.send_json(finding)


@route("GET", "/api/identities")
def api_identities(h: AppHandler) -> None:
    q = h.query()
    h.send_json({"items": h.ctx.store.list_identities(q.get("q", ""), q.get("type", ""), q.get("flag", ""))})


@route("GET", r"/api/identities/([A-Za-z0-9_.$-]{1,64})")
def api_identity(h: AppHandler, sam: str) -> None:
    person = h.ctx.store.get_identity(sam)
    if not person:
        raise HttpError(404, "Identity not found.")
    h.send_json(person)


@route("GET", "/api/tasks")
def api_tasks(h: AppHandler) -> None:
    q = h.query()
    h.send_json({"items": h.ctx.store.list_tasks(q.get("q", ""), q.get("status", ""), q.get("priority", ""), q.get("assignee", ""),
                                                 q.get("overdue") == "1")})


@route("GET", r"/api/tasks/(\d{1,9})")
def api_task(h: AppHandler, task_id: str) -> None:
    task = h.ctx.store.get_task(_int(task_id))
    if not task:
        raise HttpError(404, "Task not found.")
    h.send_json(task)


@route("GET", "/api/cases")
def api_cases(h: AppHandler) -> None:
    h.send_json({"items": h.ctx.store.list_cases()})


@route("GET", r"/api/cases/(\d{1,9})")
def api_case(h: AppHandler, case_id: str) -> None:
    case = h.ctx.store.get_case(_int(case_id))
    if not case:
        raise HttpError(404, "Case not found.")
    h.send_json(case)


@route("GET", "/api/audit", "admin")
def api_audit(h: AppHandler) -> None:
    h.send_json({"items": h.ctx.store.list_audit()})


# ---------------------------------------------------------------------------- write APIs (application data only)
@route("POST", "/api/tasks", "write")
def api_task_create(h: AppHandler) -> None:
    data = schemas.validate(h.read_json(), schemas.TASK_CREATE)
    store = h.ctx.store
    if data.get("finding_id") and not store.get_finding(data["finding_id"]):
        raise HttpError(422, "Some fields need attention.", {"finding_id": "Finding not found."})
    if data.get("identity_sam") and not store.get_identity(data["identity_sam"]):
        raise HttpError(422, "Some fields need attention.", {"identity_sam": "Identity not found."})
    if data.get("case_id") and not store.get_case(data["case_id"]):
        raise HttpError(422, "Some fields need attention.", {"case_id": "Case not found."})
    task_id = store.create_task(data, h.user)
    h.audit("TASK_CREATED", f"#{task_id} {data['title']}")
    h.send_json(store.get_task(task_id), 201)


@route("PATCH", r"/api/tasks/(\d{1,9})", "write")
def api_task_update(h: AppHandler, task_id: str) -> None:
    changes = schemas.validate(h.read_json(), schemas.TASK_UPDATE, partial=True)
    if not h.ctx.store.update_task(_int(task_id), changes):
        raise HttpError(404, "Task not found.")
    h.audit("TASK_UPDATED", f"#{task_id} " + ", ".join(f"{k}={v}" for k, v in changes.items() if k != "detail"))
    h.send_json(h.ctx.store.get_task(_int(task_id)))


@route("POST", r"/api/tasks/(\d{1,9})/comments", "write")
def api_task_comment(h: AppHandler, task_id: str) -> None:
    data = schemas.validate(h.read_json(), schemas.COMMENT_CREATE)
    if not h.ctx.store.add_comment(_int(task_id), h.user, data["body"]):
        raise HttpError(404, "Task not found.")
    h.audit("TASK_COMMENT", f"#{task_id}")
    h.send_json(h.ctx.store.get_task(_int(task_id)), 201)


@route("PATCH", r"/api/findings/(\d{1,9})", "write")
def api_finding_update(h: AppHandler, finding_pk: str) -> None:
    data = schemas.validate(h.read_json(), schemas.FINDING_UPDATE)
    if not h.ctx.store.update_finding_status(_int(finding_pk), data["status"], data.get("note")):
        raise HttpError(404, "Finding not found.")
    h.audit("FINDING_STATUS", f"#{finding_pk} -> {data['status']}")
    h.send_json(h.ctx.store.get_finding(_int(finding_pk)))


@route("PATCH", r"/api/cases/(\d{1,9})/checks/(\d{1,9})", "write")
def api_check_update(h: AppHandler, case_id: str, check_id: str) -> None:
    data = schemas.validate(h.read_json(), schemas.CHECK_UPDATE)
    if data["state"] == "verified" and not data.get("note"):
        raise HttpError(422, "Some fields need attention.", {"note": "Say what the confirmation is based on."})
    if not h.ctx.store.update_check(_int(case_id), _int(check_id), data["state"], data.get("note"), h.user):
        raise HttpError(404, "Checklist item not found.")
    h.audit("CASE_CHECK", f"case #{case_id} check #{check_id} -> {data['state']}")
    h.send_json(h.ctx.store.get_case(_int(case_id)))


@route("POST", "/api/ai/explain", "post")
def api_explain(h: AppHandler) -> None:
    data = schemas.validate(h.read_json(), schemas.AI_EXPLAIN)
    result = ai_analyst.explain(h.ctx.store, h.ctx.ai_config, data["subject_type"], data.get("subject_id"),
                                data.get("question"), data.get("use_model", True), data.get("focus"))
    h.audit("AI_EXPLAIN", f"{data['subject_type']} {data.get('subject_id') or ''} via {result['source']}")
    h.send_json(result)


@route("POST", "/api/import", "write")
def api_import(h: AppHandler) -> None:
    """Load the JSON written by the read-only PowerShell assessment. The path comes from the configuration only."""
    if h.ctx.demo:
        normalized, source = ingest.normalize_assessment(demo_data.build_sample_assessment()), "Synthetic demo scan"
    else:
        if h.ctx.assessment_path is None:
            raise HttpError(422, "No assessment output folder is configured.")
        normalized, source = ingest.load_assessment_file(h.ctx.assessment_path), "PowerShell assessment file"
    scan_id = h.ctx.store.save_scan(normalized, source)
    h.audit("SCAN_IMPORTED", f"scan #{scan_id}, {len(normalized['findings'])} findings, coverage {normalized['scan']['coverage']}")
    h.send_json({"scan_id": scan_id, "findings": len(normalized["findings"]), "identities": len(normalized["identities"]),
                 "coverage": normalized["scan"]["coverage"], "grade": normalized["scan"]["grade"], "warnings": normalized["warnings"]})


# ---------------------------------------------------------------------------- reports
def _download(h: AppHandler, body: bytes | None, content_type: str, filename: str) -> None:
    if body is None:
        raise HttpError(404, "Report not found.")
    h.audit("REPORT_EXPORTED", filename)
    h._send(200, body, content_type, {"Content-Disposition": f'attachment; filename="{filename}"'})


@route("GET", "/reports/executive")
def report_exec_html(h: AppHandler) -> None:
    h._send(200, reports.executive_html(h.ctx.store), "text/html; charset=utf-8", same_origin_frame=True)


@route("GET", r"/reports/executive\.pdf")
def report_exec_pdf(h: AppHandler) -> None:
    _download(h, reports.executive_pdf(h.ctx.store), "application/pdf", "identity-security-summary.pdf")


@route("GET", r"/reports/case/(\d{1,9})")
def report_case_html(h: AppHandler, case_id: str) -> None:
    body = reports.case_report_html(h.ctx.store, _int(case_id))
    if body is None:
        raise HttpError(404, "Case not found.")
    h._send(200, body, "text/html; charset=utf-8", same_origin_frame=True)


@route("GET", r"/reports/case/(\d{1,9})\.pdf")
def report_case_pdf(h: AppHandler, case_id: str) -> None:
    case = h.ctx.store.get_case(_int(case_id))
    _download(h, reports.case_report_pdf(h.ctx.store, _int(case_id)), "application/pdf",
              f"{case['case_key'] if case else 'case'}-report.pdf")


@route("GET", r"/reports/case/(\d{1,9})\.json")
def report_case_json(h: AppHandler, case_id: str) -> None:
    data = reports.case_report_data(h.ctx.store, _int(case_id))
    body = json.dumps(data, indent=2).encode("utf-8") if data else None
    _download(h, body, "application/json; charset=utf-8", f"{data['case']['case_key'] if data else 'case'}-report.json")


@route("GET", r"/reports/findings\.csv")
def report_findings_csv(h: AppHandler) -> None:
    _download(h, reports.findings_csv(h.ctx.store), "text/csv; charset=utf-8", "findings-register.csv")


@route("GET", r"/reports/tasks\.csv")
def report_tasks_csv(h: AppHandler) -> None:
    _download(h, reports.tasks_csv(h.ctx.store), "text/csv; charset=utf-8", "work-queue.csv")


# ---------------------------------------------------------------------------- startup
def load_config(path: Path | None) -> dict[str, Any]:
    if path and path.is_file():
        return json.loads(path.read_text(encoding="utf-8-sig"))
    return {}


def build_context(project_root: Path, demo: bool, port: int | None = None, db_path: Path | None = None,
                  config_path: Path | None = None, ai_enabled: bool | None = None) -> AppContext:
    config_path = config_path or project_root / "config" / "sentinel.config.json"
    config = load_config(config_path)
    app_cfg = config.get("Application") or {}
    if demo:
        db_path = db_path or project_root / "demo" / "data" / "ad-sentinel-demo.sqlite"
        credentials, assessment_path = None, None
    else:
        db_path = db_path or Path(app_cfg.get("DatabasePath") or project_root / "data" / "ad-sentinel.sqlite")
        credentials = CredentialStore.from_sources(credentials_file=config_path.parent / "portal_users.json")
        out_dir = (config.get("Environment") or {}).get("OutputDirectory")
        assessment_path = Path(out_dir) / "Sentinel_Assessment_Latest.json" if out_dir else None
    store = Store(db_path)
    if demo and store.get_meta("seeded") and store.get_meta("seed_date") != datetime.date.today().isoformat():
        # Demo dates are generated relative to the day they were seeded. A database seeded on another
        # day would show shifted due dates, so it is rebuilt to keep the demonstration consistent.
        del store
        Path(db_path).unlink()
        store = Store(db_path)
        context_note = "Demo data was rebuilt for today's date."
    else:
        context_note = ""
    if demo:
        demo_data.seed(store)
    context = AppContext(store, credentials, config, demo, assessment_path, port if port is not None else int(app_cfg.get("Port", 8765)))
    context.startup_note = context_note
    if ai_enabled is not None:
        context.ai_config["Enabled"] = ai_enabled
    return context
