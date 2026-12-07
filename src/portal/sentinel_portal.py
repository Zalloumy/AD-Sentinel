#!/usr/bin/env python3
"""
AD-Sentinel 3.0 — Protected Localhost Security Governance Portal.

File location: C:\\AD-Sentinel\\src\\portal\\sentinel_portal.py

Security controls implemented:
  1. Strict loopback binding (127.0.0.1:8443); rejects non-loopback interfaces.
  2. Normal port validation (1..65535) with explicit allow_ephemeral_port flag
     restricted to automated self-tests.
  3. Fail-closed credential loading (no hardcoded default passwords in source).
  4. Per-user 16-byte cryptographic salts + PBKDF2-HMAC-SHA256 (310,000 iterations).
  5. Constant-time credential, session, and CSRF verification via hmac.compare_digest().
  6. Separate 'admin' and 'auditor' roles with strict read-only RBAC enforcement.
  7. Mandatory X-CSRF-Token validation on session POST /logout (rejects both
     missing and mismatched tokens with HTTP 403).
  8. Explicit file allowlisting (AD-Sentinel-Dashboard.html and
     Sentinel_Assessment_Latest.json) with path traversal protection.
  9. Native TLS 1.2+ (HTTPS) support via ssl.SSLContext, plus signed HttpOnly
     session cookies alongside HTTP Basic Authentication.
 10. Full HTTP security headers (CSP compatible with AD-Sentinel-Dashboard.html,
     X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Cache-Control).
 11. Structured JSONL audit logging to C:\\AD-Sentinel\\Logs\\Portal_Access_Audit.log
     with zero credential, session token, or Authorization header leakage.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import datetime
import getpass
import hashlib
import hmac
import html
import http.client
import http.cookies
import json
import os
import secrets
import ssl
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


PBKDF2_ALGORITHM = "sha256"
PBKDF2_ITERATIONS = 310_000
SALT_BYTES = 16
MIN_PASSWORD_LENGTH = 12
SESSION_TTL_SECONDS = 3600  # 1 hour session lifetime
ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost"}

# CSP tailored for AD-Sentinel-Dashboard.html (which uses embedded JSON, inline styles,
# oninput/onchange="renderFindings()", and onclick="window.print()") while blocking
# all external origins, framing, plugins, and network data exfiltration.
CSP_DASHBOARD = (
    "default-src 'none'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)

# Strict CSP for JSON API endpoints, login pages, and error responses.
CSP_STRICT = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)


class PortalConfigurationError(RuntimeError):
    """Raised when required portal security configuration or credentials are missing."""


def utc_now_iso() -> str:
    """Returns current UTC timestamp in ISO-8601 format."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def derive_password_hash(
    password: str,
    salt_hex: str,
    iterations: int = PBKDF2_ITERATIONS,
) -> str:
    """Computes PBKDF2-HMAC-SHA256 hex digest using a per-user hex salt."""
    salt_bytes = bytes.fromhex(salt_hex)
    derived = hashlib.pbkdf2_hmac(
        PBKDF2_ALGORITHM,
        password.encode("utf-8"),
        salt_bytes,
        iterations,
    )
    return derived.hex()


def create_user_record(password: str, role: str, iterations: int = PBKDF2_ITERATIONS) -> dict[str, Any]:
    """Creates a salted PBKDF2 user credential record."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PortalConfigurationError(
            f"Password for role '{role}' must be at least {MIN_PASSWORD_LENGTH} characters."
        )
    salt_hex = secrets.token_hex(SALT_BYTES)
    pwd_hash = derive_password_hash(password, salt_hex, iterations=iterations)
    return {
        "role": role,
        "salt": salt_hex,
        "iterations": iterations,
        "hash": pwd_hash,
    }


class CredentialStore:
    """
    Holds salted password hashes for 'admin' and 'auditor' roles and performs
    constant-time verification. Never stores plaintext passwords.
    """

    def __init__(self, users: dict[str, dict[str, Any]]) -> None:
        required_accounts = {"admin": "Admin", "auditor": "Auditor"}
        for username, expected_role in required_accounts.items():
            if username not in users:
                raise PortalConfigurationError(
                    f"Missing required account '{username}' in credential store."
                )
            rec = users[username]
            if rec.get("role") != expected_role:
                raise PortalConfigurationError(
                    f"Account '{username}' must have role '{expected_role}'."
                )
            if not rec.get("salt") or not rec.get("hash"):
                raise PortalConfigurationError(
                    f"Account '{username}' is missing salt or hash."
                )
            try:
                bytes.fromhex(str(rec["salt"]))
                bytes.fromhex(str(rec["hash"]))
            except ValueError as exc:
                raise PortalConfigurationError(
                    f"Account '{username}' has invalid hex salt or hash."
                ) from exc

        self._users = users
        self._dummy_salt = secrets.token_hex(SALT_BYTES)
        self._dummy_hash = derive_password_hash("DummyPasswordForTimingSafety!2026", self._dummy_salt)

    @classmethod
    def from_sources(
        cls,
        credentials_file: Path | None = None,
        env: dict[str, str] | None = None,
    ) -> "CredentialStore":
        """
        Loads credentials from a hashed JSON credential file or environment variables.
        Fails closed if neither source provides valid credentials for admin and auditor.
        """
        env_map = env if env is not None else os.environ

        if credentials_file and credentials_file.is_file():
            try:
                raw = json.loads(credentials_file.read_text(encoding="utf-8"))
                users = raw.get("users", raw)
                if not isinstance(users, dict):
                    raise PortalConfigurationError("Invalid format in portal credentials file.")
                return cls(users)
            except json.JSONDecodeError as exc:
                raise PortalConfigurationError(
                    f"Failed to parse credentials JSON at '{credentials_file}': {exc}"
                ) from exc

        admin_pass = env_map.get("SENTINEL_ADMIN_PASS", "")
        auditor_pass = env_map.get("SENTINEL_AUDITOR_PASS", "")

        if not admin_pass or not auditor_pass:
            raise PortalConfigurationError(
                "Portal credentials are not configured. Fail-closed startup triggered.\n"
                "To configure credentials safely (no hardcoded passwords allowed):\n"
                "  Option 1 (Persistent salted hashes): Run:\n"
                "    python sentinel_portal.py --init-credentials\n"
                "  Option 2 (Environment variables for current session): Set both:\n"
                "    $env:SENTINEL_ADMIN_PASS   (minimum 12 characters)\n"
                "    $env:SENTINEL_AUDITOR_PASS (minimum 12 characters)"
            )

        if hmac.compare_digest(admin_pass, auditor_pass):
            raise PortalConfigurationError(
                "SENTINEL_ADMIN_PASS and SENTINEL_AUDITOR_PASS must be distinct."
            )

        users = {
            "admin": create_user_record(admin_pass, role="Admin"),
            "auditor": create_user_record(auditor_pass, role="Auditor"),
        }
        return cls(users)

    def verify(self, username: str, password: str) -> tuple[bool, str, str]:
        """
        Verifies username and password in constant time.
        Returns (authenticated: bool, canonical_username: str, role: str).
        """
        candidate_user = (username or "").strip()
        matched_record: dict[str, Any] | None = None
        matched_username = ""

        for stored_user, rec in self._users.items():
            if hmac.compare_digest(candidate_user.encode("utf-8"), stored_user.encode("utf-8")):
                matched_record = rec
                matched_username = stored_user

        if matched_record is None:
            # Perform dummy PBKDF2 work to prevent username enumeration via timing
            candidate_hash = derive_password_hash(password or "", self._dummy_salt, PBKDF2_ITERATIONS)
            hmac.compare_digest(candidate_hash, self._dummy_hash)
            return False, "invalid_user", "None"

        salt_hex = str(matched_record["salt"])
        iterations = int(matched_record.get("iterations", PBKDF2_ITERATIONS))
        expected_hash = str(matched_record["hash"])

        candidate_hash = derive_password_hash(password or "", salt_hex, iterations=iterations)
        is_valid = hmac.compare_digest(candidate_hash, expected_hash)
        if not is_valid:
            return False, matched_username, "None"

        return True, matched_username, str(matched_record["role"])


class SessionManager:
    """
    Manages short-lived HMAC-SHA256 signed session tokens and CSRF tokens
    so browser users do not need to re-send HTTP Basic Auth credentials on every request.
    """

    def __init__(self, ttl_seconds: int = SESSION_TTL_SECONDS) -> None:
        self._secret = secrets.token_bytes(32)
        self._ttl = ttl_seconds
        self._revoked_nonces: set[str] = set()
        self._lock = threading.Lock()

    def issue_session(self, username: str, role: str) -> tuple[str, str]:
        """Returns (session_token, csrf_token)."""
        exp = int(time.time()) + self._ttl
        nonce = secrets.token_hex(12)
        payload_obj = {"u": username, "r": role, "exp": exp, "n": nonce}
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        session_token = f"{payload_b64}.{sig}"
        csrf_token = hmac.new(
            self._secret, f"csrf:{nonce}:{username}".encode("utf-8"), hashlib.sha256
        ).hexdigest()
        return session_token, csrf_token

    def verify_session(self, token: str) -> tuple[bool, str, str, str]:
        """
        Verifies a signed session token.
        Returns (valid, username, role, csrf_token).
        """
        if not token or "." not in token:
            return False, "anonymous", "None", ""
        parts = token.split(".", 1)
        if len(parts) != 2:
            return False, "anonymous", "None", ""

        payload_b64, sig = parts
        expected_sig = hmac.new(
            self._secret, payload_b64.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False, "anonymous", "None", ""

        try:
            raw_json = base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8")
            data = json.loads(raw_json)
            exp = int(data.get("exp", 0))
            username = str(data.get("u", ""))
            role = str(data.get("r", ""))
            nonce = str(data.get("n", ""))
        except (ValueError, KeyError, binascii.Error):
            return False, "anonymous", "None", ""

        if int(time.time()) > exp or not username or not role or not nonce:
            return False, "anonymous", "None", ""

        with self._lock:
            if nonce in self._revoked_nonces:
                return False, "anonymous", "None", ""

        csrf_token = hmac.new(
            self._secret, f"csrf:{nonce}:{username}".encode("utf-8"), hashlib.sha256
        ).hexdigest()
        return True, username, role, csrf_token

    def revoke_session(self, token: str) -> None:
        """Revokes a session token's nonce upon logout."""
        valid, _, _, _ = self.verify_session(token)
        if not valid:
            return
        payload_b64 = token.split(".", 1)[0]
        try:
            data = json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8"))
            nonce = str(data.get("n", ""))
            if nonce:
                with self._lock:
                    self._revoked_nonces.add(nonce)
        except Exception:
            pass


class PortalConfig:
    """Resolved paths and runtime settings for the AD-Sentinel Portal."""

    def __init__(
        self,
        output_dir: Path,
        logs_dir: Path,
        dashboard_path: Path | None = None,
        latest_json_path: Path | None = None,
        portal_audit_log_path: Path | None = None,
        safety_gate_log_path: Path | None = None,
        credentials_path: Path | None = None,
        host: str = "127.0.0.1",
        port: int = 8443,
        tls_enabled: bool = False,
        allow_ephemeral_port: bool = False,
    ) -> None:
        if host not in ALLOWED_LOOPBACK_HOSTS:
            raise PortalConfigurationError(
                f"Refusing to bind to non-loopback address '{host}'. "
                f"Portal must bind strictly to 127.0.0.1."
            )

        min_port = 0 if allow_ephemeral_port else 1
        if isinstance(port, bool) or not (min_port <= int(port) <= 65535):
            raise PortalConfigurationError(
                f"Invalid TCP port: {port}. Port must be between {min_port} and 65535."
            )

        self.output_dir = output_dir.resolve()
        self.logs_dir = logs_dir.resolve()
        self.dashboard_path = (dashboard_path or (self.output_dir / "AD-Sentinel-Dashboard.html")).resolve()
        self.latest_json_path = (latest_json_path or (self.output_dir / "Sentinel_Assessment_Latest.json")).resolve()
        self.portal_audit_log_path = (portal_audit_log_path or (self.logs_dir / "Portal_Access_Audit.log")).resolve()
        self.safety_gate_log_path = (safety_gate_log_path or (self.logs_dir / "SafetyGate_Audit.jsonl")).resolve()
        self.credentials_path = (
            credentials_path.resolve()
            if credentials_path
            else (self.output_dir / "config" / "portal_users.json").resolve()
        )
        self.host = "127.0.0.1"
        self.port = int(port)
        self.tls_enabled = bool(tls_enabled)
        self.allow_ephemeral_port = bool(allow_ephemeral_port)

    @classmethod
    def from_sentinel_config(
        cls,
        config_path: Path | None = None,
        host: str = "127.0.0.1",
        port: int = 8443,
        credentials_path: Path | None = None,
        tls_enabled: bool = False,
        allow_ephemeral_port: bool = False,
    ) -> "PortalConfig":
        """Loads directory paths from config/sentinel.config.json if present."""
        if config_path is None:
            candidate = Path(__file__).resolve().parent.parent.parent / "config" / "sentinel.config.json"
            fallback = Path("C:/AD-Sentinel/config/sentinel.config.json")
            config_path = candidate if candidate.is_file() else fallback

        output_dir = Path("C:/AD-Sentinel")
        logs_dir = Path("C:/AD-Sentinel/Logs")
        safety_gate_log: Path | None = None

        if config_path and config_path.is_file():
            try:
                raw_cfg = json.loads(config_path.read_text(encoding="utf-8-sig"))
                env_cfg = raw_cfg.get("Environment", {})
                dr_cfg = raw_cfg.get("DisasterRecoveryGate", {})
                if env_cfg.get("OutputDirectory"):
                    output_dir = Path(env_cfg["OutputDirectory"])
                if env_cfg.get("LogsDirectory"):
                    logs_dir = Path(env_cfg["LogsDirectory"])
                if dr_cfg.get("GateAuditLogPath"):
                    safety_gate_log = Path(dr_cfg["GateAuditLogPath"])
            except Exception as exc:
                raise PortalConfigurationError(
                    f"Unable to parse configuration file '{config_path}': {exc}"
                ) from exc

        default_creds = (
            config_path.parent / "portal_users.json"
            if (config_path and config_path.is_file())
            else output_dir / "config" / "portal_users.json"
        )
        return cls(
            output_dir=output_dir,
            logs_dir=logs_dir,
            safety_gate_log_path=safety_gate_log,
            credentials_path=credentials_path or default_creds,
            host=host,
            port=port,
            tls_enabled=tls_enabled,
            allow_ephemeral_port=allow_ephemeral_port,
        )


class SentinelPortalServer(ThreadingHTTPServer):
    """Threaded localhost HTTP/HTTPS server holding portal state."""

    # SO_REUSEADDR on Windows would let another process bind the same port.
    allow_reuse_address = os.name != "nt"

    def server_bind(self) -> None:
        import socket
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def __init__(
        self,
        portal_config: PortalConfig,
        credential_store: CredentialStore,
        session_manager: SessionManager | None = None,
    ) -> None:
        self.portal_config = portal_config
        self.credential_store = credential_store
        self.session_manager = session_manager or SessionManager()
        self.log_lock = threading.Lock()
        super().__init__((portal_config.host, portal_config.port), SentinelPortalHandler)


class SentinelPortalHandler(BaseHTTPRequestHandler):
    """
    Request handler enforcing Authentication, RBAC, Route Allowlisting,
    CSRF Verification, Security Headers, and Structured Audit Logging.
    """

    server_version = "AD-Sentinel-Portal/2.0"
    sys_version = ""

    @property
    def portal_server(self) -> SentinelPortalServer:
        return self.server  # type: ignore[return-value]

    def log_message(self, format: str, *args: Any) -> None:
        """Suppresses default BaseHTTPRequestHandler stderr logging to avoid header leaks."""
        return

    def write_audit_log(
        self,
        user: str,
        role: str,
        auth_outcome: str,
        action: str,
        status: int,
    ) -> None:
        """
        Writes a structured JSONL audit entry to Portal_Access_Audit.log.
        Never records passwords, session tokens, CSRF tokens, cookies, or Authorization headers.
        """
        cfg = self.portal_server.portal_config
        log_path = cfg.portal_audit_log_path
        raw_ua = self.headers.get("User-Agent", "")
        safe_ua = "".join(ch for ch in raw_ua[:160] if 32 <= ord(ch) <= 126)

        entry = {
            "timestamp": utc_now_iso(),
            "client_ip": self.client_address[0] if self.client_address else "127.0.0.1",
            "method": self.command or "UNKNOWN",
            "path": self._sanitized_request_path(),
            "user": user,
            "role": role,
            "auth_outcome": auth_outcome,
            "action": action,
            "http_status": int(status),
            "tls": cfg.tls_enabled,
            "user_agent": safe_ua,
        }

        with self.portal_server.log_lock:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")

    def _sanitized_request_path(self) -> str:
        """Returns the request path stripped of query strings and control characters."""
        raw = self.path or "/"
        parsed = urllib.parse.urlsplit(raw)
        clean = "".join(ch for ch in parsed.path[:256] if 32 <= ord(ch) <= 126)
        return clean or "/"

    @staticmethod
    def _is_suspicious_path(raw_path: str) -> bool:
        """Detects directory traversal sequences, backslashes, or null bytes."""
        lowered = raw_path.lower()
        suspicious_tokens = ("..", "\\", "%2e", "%2f", "%5c", "\x00", "%00")
        if any(tok in lowered for tok in suspicious_tokens):
            return True
        decoded = urllib.parse.unquote(lowered)
        return (".." in decoded) or ("\\" in decoded) or ("\x00" in decoded)

    def _send_security_headers(
        self,
        content_type: str,
        content_length: int,
        is_dashboard: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        """Applies mandatory HTTP security headers to every response."""
        csp = CSP_DASHBOARD if is_dashboard else CSP_STRICT
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_length))
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        if self.portal_server.portal_config.tls_enabled:
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self._send_security_headers(
            content_type="application/json; charset=utf-8",
            content_length=len(body),
            is_dashboard=False,
            extra_headers=extra_headers,
        )
        if not head_only:
            self.wfile.write(body)

    def _send_html(
        self,
        status: int,
        html_body: bytes,
        is_dashboard: bool = False,
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        self.send_response(status)
        self._send_security_headers(
            content_type="text/html; charset=utf-8",
            content_length=len(html_body),
            is_dashboard=is_dashboard,
            extra_headers=extra_headers,
        )
        if not head_only:
            self.wfile.write(html_body)

    def _extract_session_cookie(self) -> str:
        cookie_hdr = self.headers.get("Cookie", "")
        if not cookie_hdr:
            return ""
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(cookie_hdr)
        except http.cookies.CookieError:
            return ""
        morsel = jar.get("sentinel_session")
        return morsel.value if morsel else ""

    def authenticate(self) -> tuple[bool, str, str, str, str]:
        """
        Authenticates the request via either:
          1. Signed HttpOnly session cookie ('sentinel_session'), OR
          2. HTTP Basic Authentication ('Authorization: Basic ...').

        Returns:
          (is_authenticated, username, role, auth_outcome, csrf_token)
        """
        # 1. Check session cookie first
        session_token = self._extract_session_cookie()
        if session_token:
            valid, user, role, csrf = self.portal_server.session_manager.verify_session(session_token)
            if valid:
                return True, user, role, "SUCCESS_SESSION", csrf

        # 2. Check HTTP Basic Authentication header
        auth_hdr = self.headers.get("Authorization", "")
        if not auth_hdr:
            if session_token:
                return False, "anonymous", "None", "INVALID_OR_EXPIRED_SESSION", ""
            return False, "anonymous", "None", "MISSING_CREDENTIALS", ""

        parts = auth_hdr.strip().split(" ", 1)
        if len(parts) != 2 or not hmac.compare_digest(parts[0].lower(), "basic"):
            return False, "anonymous", "None", "MALFORMED_AUTH_HEADER", ""

        try:
            decoded_bytes = base64.b64decode(parts[1].strip(), validate=True)
            decoded_str = decoded_bytes.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return False, "anonymous", "None", "MALFORMED_AUTH_HEADER", ""

        if ":" not in decoded_str:
            return False, "anonymous", "None", "MALFORMED_AUTH_HEADER", ""

        username, password = decoded_str.split(":", 1)
        ok, canon_user, role = self.portal_server.credential_store.verify(username, password)
        if not ok:
            return False, canon_user, "None", "INVALID_CREDENTIALS", ""

        return True, canon_user, role, "SUCCESS_BASIC", ""

    def _send_unauthorized(self, user: str, auth_outcome: str, head_only: bool = False) -> None:
        self.write_audit_log(
            user=user,
            role="None",
            auth_outcome=auth_outcome,
            action="AUTH_CHALLENGE_401",
            status=401,
        )
        self._send_json(
            status=401,
            payload={
                "error": "Unauthorized",
                "message": "Valid Admin or Auditor credentials are required. You may also sign in at /login.",
            },
            extra_headers={"WWW-Authenticate": 'Basic realm="AD-Sentinel Governance Portal", charset="UTF-8"'},
            head_only=head_only,
        )

    def _render_login_page(self, error_msg: str = "") -> bytes:
        err_block = (
            f'<div class="err">{html.escape(error_msg)}</div>' if error_msg else ""
        )
        page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>AD-Sentinel // Portal Sign-In</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0b0f19; color: #f1f5f9; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }}
  .box {{ background: #111827; border: 1px solid #334155; border-radius: 10px; padding: 28px; width: 360px; }}
  h1 {{ font-size: 18px; color: #38bdf8; margin: 0 0 6px 0; }}
  p {{ font-size: 12px; color: #94a3b8; margin: 0 0 18px 0; }}
  label {{ display: block; font-size: 12px; margin-bottom: 4px; color: #cbd5e1; }}
  input {{ width: 100%; box-sizing: border-box; padding: 8px 10px; margin-bottom: 14px; border-radius: 6px; border: 1px solid #334155; background: #1e293b; color: #f1f5f9; }}
  button {{ width: 100%; padding: 9px; background: #38bdf8; color: #0f172a; border: none; border-radius: 6px; font-weight: 700; cursor: pointer; }}
  .err {{ background: rgba(239,68,68,0.2); border: 1px solid #ef4444; color: #f87171; padding: 8px 10px; border-radius: 6px; font-size: 12px; margin-bottom: 14px; }}
</style>
</head>
<body>
  <div class="box">
    <h1>AD-SENTINEL // Governance Portal</h1>
    <p>Localhost Read-Only Compliance &amp; Risk Interface (127.0.0.1)</p>
    {err_block}
    <form method="POST" action="/login" autocomplete="off">
      <label for="username">Role Username (admin / auditor)</label>
      <input type="text" id="username" name="username" required>
      <label for="password">Password</label>
      <input type="password" id="password" name="password" required>
      <button type="submit">Sign In</button>
    </form>
  </div>
</body>
</html>"""
        return page.encode("utf-8")

    def _handle_request(self, head_only: bool = False) -> None:
        raw_path = urllib.parse.urlsplit(self.path or "/").path

        # 1. Immediate path traversal & malformed URL check
        if self._is_suspicious_path(self.path or "") or self._is_suspicious_path(raw_path):
            self.write_audit_log(
                user="anonymous",
                role="None",
                auth_outcome="N/A",
                action="PATH_TRAVERSAL_BLOCKED",
                status=400,
            )
            self._send_json(
                status=400,
                payload={"error": "Bad Request", "message": "Invalid path characters detected."},
                head_only=head_only,
            )
            return

        # 2. Public login form route (GET /login)
        if raw_path == "/login":
            self.write_audit_log(
                user="anonymous",
                role="None",
                auth_outcome="PUBLIC_LOGIN_PAGE",
                action="VIEW_LOGIN_FORM",
                status=200,
            )
            self._send_html(200, self._render_login_page(), is_dashboard=False, head_only=head_only)
            return

        # 3. Authenticate user (Session Cookie or HTTP Basic Auth)
        authed, user, role, auth_outcome, csrf_token = self.authenticate()
        if not authed:
            self._send_unauthorized(user=user, auth_outcome=auth_outcome, head_only=head_only)
            return

        cfg = self.portal_server.portal_config

        # 4. Route dispatch with explicit allowlist & RBAC
        if raw_path in ("/", "/dashboard", "/AD-Sentinel-Dashboard.html"):
            if not cfg.dashboard_path.is_file():
                self.write_audit_log(user, role, auth_outcome, "DASHBOARD_FILE_MISSING", 404)
                self._send_json(
                    status=404,
                    payload={
                        "error": "Dashboard Not Found",
                        "message": "AD-Sentinel-Dashboard.html has not been generated yet. Run Invoke-SentinelAssessment.ps1 first.",
                    },
                    head_only=head_only,
                )
                return

            html_bytes = cfg.dashboard_path.read_bytes()
            self.write_audit_log(user, role, auth_outcome, "VIEW_DASHBOARD", 200)
            self._send_html(200, html_bytes, is_dashboard=True, head_only=head_only)
            return

        if raw_path in ("/Sentinel_Assessment_Latest.json", "/api/assessment"):
            if not cfg.latest_json_path.is_file():
                self.write_audit_log(user, role, auth_outcome, "ASSESSMENT_JSON_MISSING", 404)
                self._send_json(
                    status=404,
                    payload={
                        "error": "Assessment JSON Not Found",
                        "message": "Sentinel_Assessment_Latest.json has not been generated yet.",
                    },
                    head_only=head_only,
                )
                return

            raw_json_bytes = cfg.latest_json_path.read_bytes()
            self.write_audit_log(user, role, auth_outcome, "READ_ASSESSMENT_JSON", 200)
            self.send_response(200)
            self._send_security_headers(
                content_type="application/json; charset=utf-8",
                content_length=len(raw_json_bytes),
                is_dashboard=False,
            )
            if not head_only:
                self.wfile.write(raw_json_bytes)
            return

        if raw_path == "/api/health":
            self.write_audit_log(user, role, auth_outcome, "VIEW_HEALTH", 200)
            health_payload: dict[str, Any] = {
                "status": "ok",
                "service": "AD-Sentinel Governance Portal",
                "authenticated_user": user,
                "role": role,
                "mode": "READ_ONLY",
                "dashboard_present": cfg.dashboard_path.is_file(),
                "assessment_json_present": cfg.latest_json_path.is_file(),
            }
            extra_hdrs: dict[str, str] | None = None
            if csrf_token:
                health_payload["csrf_token"] = csrf_token
                extra_hdrs = {"X-CSRF-Token": csrf_token}
            self._send_json(
                status=200,
                payload=health_payload,
                extra_headers=extra_hdrs,
                head_only=head_only,
            )
            return

        if raw_path == "/api/admin/audit-log":
            if role != "Admin":
                self.write_audit_log(user, role, "RBAC_DENIED", "ADMIN_AUDIT_LOG_FORBIDDEN", 403)
                self._send_json(
                    status=403,
                    payload={
                        "error": "Forbidden",
                        "message": "Access to portal and safety gate audit logs requires the 'Admin' role.",
                    },
                    head_only=head_only,
                )
                return

            portal_entries = self._read_jsonl_tail(cfg.portal_audit_log_path, max_lines=50)
            gate_entries = self._read_jsonl_tail(cfg.safety_gate_log_path, max_lines=25)
            self.write_audit_log(user, role, auth_outcome, "VIEW_ADMIN_AUDIT_LOG", 200)
            self._send_json(
                status=200,
                payload={
                    "portal_access_audit": portal_entries,
                    "safety_gate_audit": gate_entries,
                },
                head_only=head_only,
            )
            return

        if raw_path == "/api/admin/security-status":
            if role != "Admin":
                self.write_audit_log(user, role, "RBAC_DENIED", "ADMIN_SEC_STATUS_FORBIDDEN", 403)
                self._send_json(
                    status=403,
                    payload={
                        "error": "Forbidden",
                        "message": "Access to security posture metadata requires the 'Admin' role.",
                    },
                    head_only=head_only,
                )
                return

            self.write_audit_log(user, role, auth_outcome, "VIEW_ADMIN_SECURITY_STATUS", 200)
            self._send_json(
                status=200,
                payload={
                    "bind_address": f"{cfg.host}:{cfg.port}",
                    "tls_enabled": cfg.tls_enabled,
                    "password_kdf": f"PBKDF2-HMAC-{PBKDF2_ALGORITHM.upper()}",
                    "pbkdf2_iterations": PBKDF2_ITERATIONS,
                    "active_directory_mutation_endpoints": False,
                    "powershell_execution_endpoints": False,
                    "dashboard_file": {
                        "exists": cfg.dashboard_path.is_file(),
                        "size_bytes": cfg.dashboard_path.stat().st_size if cfg.dashboard_path.is_file() else 0,
                    },
                    "assessment_json_file": {
                        "exists": cfg.latest_json_path.is_file(),
                        "size_bytes": cfg.latest_json_path.stat().st_size if cfg.latest_json_path.is_file() else 0,
                    },
                },
                head_only=head_only,
            )
            return

        # 5. Everything else is strictly denied (no arbitrary file serving)
        self.write_audit_log(user, role, auth_outcome, "ROUTE_NOT_FOUND", 404)
        self._send_json(
            status=404,
            payload={
                "error": "Not Found",
                "message": "Requested resource is not on the portal allowlist.",
            },
            head_only=head_only,
        )

    @staticmethod
    def _read_jsonl_tail(file_path: Path, max_lines: int = 50) -> list[dict[str, Any]]:
        if not file_path.is_file():
            return []
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
            results: list[dict[str, Any]] = []
            for line in lines[-max_lines:]:
                line = line.strip()
                if not line:
                    continue
                try:
                    results.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
            return results
        except OSError:
            return []

    def do_GET(self) -> None:
        self._handle_request(head_only=False)

    def do_HEAD(self) -> None:
        self._handle_request(head_only=True)

    def do_POST(self) -> None:
        """
        Permits POST strictly for /login and /logout session management.
        All other POST routes or administrative mutation attempts return 405.
        """
        raw_path = urllib.parse.urlsplit(self.path or "/").path

        if self._is_suspicious_path(self.path or "") or self._is_suspicious_path(raw_path):
            self.write_audit_log("anonymous", "None", "N/A", "PATH_TRAVERSAL_BLOCKED", 400)
            self._send_json(400, {"error": "Bad Request", "message": "Invalid path characters detected."})
            return

        if raw_path == "/login":
            content_len = int(self.headers.get("Content-Length", "0") or "0")
            if content_len <= 0 or content_len > 4096:
                self.write_audit_log("anonymous", "None", "INVALID_LOGIN_BODY", "LOGIN_FAILED", 400)
                self._send_html(400, self._render_login_page("Invalid request payload."))
                return

            body = self.rfile.read(content_len).decode("utf-8", errors="replace")
            form = urllib.parse.parse_qs(body, keep_blank_values=True)
            username = (form.get("username", [""])[0]).strip()
            password = form.get("password", [""])[0]

            ok, canon_user, role = self.portal_server.credential_store.verify(username, password)
            if not ok:
                self.write_audit_log(canon_user, "None", "INVALID_CREDENTIALS", "SESSION_LOGIN_FAILED", 401)
                self._send_html(401, self._render_login_page("Invalid username or password."))
                return

            session_token, csrf_token = self.portal_server.session_manager.issue_session(canon_user, role)
            cookie_flags = "HttpOnly; Path=/; SameSite=Strict; Max-Age=3600"
            if self.portal_server.portal_config.tls_enabled:
                cookie_flags += "; Secure"

            self.write_audit_log(canon_user, role, "SUCCESS_FORM_LOGIN", "SESSION_ISSUED", 303)
            self.send_response(303)
            self._send_security_headers(
                content_type="text/html; charset=utf-8",
                content_length=0,
                is_dashboard=False,
                extra_headers={
                    "Location": "/",
                    "Set-Cookie": f"sentinel_session={session_token}; {cookie_flags}",
                    "X-CSRF-Token": csrf_token,
                },
            )
            return

        if raw_path == "/logout":
            authed, user, role, outcome, expected_csrf = self.authenticate()
            if not authed:
                self._send_unauthorized(user=user, auth_outcome=outcome)
                return

            csrf_hdr = self.headers.get("X-CSRF-Token", "").strip()
            if not expected_csrf or not csrf_hdr or not hmac.compare_digest(csrf_hdr, expected_csrf):
                self.write_audit_log(
                    user=user,
                    role=role,
                    auth_outcome="CSRF_VALIDATION_FAILED",
                    action="LOGOUT_REJECTED",
                    status=403,
                )
                self._send_json(
                    status=403,
                    payload={
                        "error": "Forbidden",
                        "message": "A valid session and matching X-CSRF-Token header are required to log out.",
                    },
                )
                return

            token = self._extract_session_cookie()
            if token:
                self.portal_server.session_manager.revoke_session(token)

            self.write_audit_log(user, role, outcome, "SESSION_LOGOUT", 200)
            self._send_json(
                status=200,
                payload={"status": "logged_out"},
                extra_headers={
                    "Set-Cookie": "sentinel_session=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0"
                },
            )
            return

        self._reject_disallowed_method()

    def do_PUT(self) -> None:
        self._reject_disallowed_method()

    def do_DELETE(self) -> None:
        self._reject_disallowed_method()

    def do_PATCH(self) -> None:
        self._reject_disallowed_method()

    def _reject_disallowed_method(self) -> None:
        self.write_audit_log(
            user="anonymous",
            role="None",
            auth_outcome="METHOD_NOT_ALLOWED",
            action=f"REJECT_{self.command}",
            status=405,
        )
        self._send_json(
            status=405,
            payload={
                "error": "Method Not Allowed",
                "message": "Portal is strictly read-only. Active Directory modifications and command execution are prohibited.",
            },
            extra_headers={"Allow": "GET, HEAD, POST"},
        )


def create_tls_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    """Creates a hardened TLS 1.2+ SSLContext for https://127.0.0.1:8443."""
    if not cert_path.is_file():
        raise PortalConfigurationError(f"TLS certificate file not found: '{cert_path}'")
    if not key_path.is_file():
        raise PortalConfigurationError(f"TLS private key file not found: '{key_path}'")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return context


def initialize_credentials_interactive(target_path: Path) -> int:
    """
    Interactive CLI utility to initialize salted PBKDF2-HMAC-SHA256 credentials
    for 'admin' and 'auditor' without exposing passwords on the command line.
    """
    print("[*] Initializing AD-Sentinel Portal Credentials")
    print(f"[*] Target credential store: {target_path}")
    print(f"[*] Minimum password length: {MIN_PASSWORD_LENGTH} characters\n")

    admin_pw = getpass.getpass("Enter new password for 'admin' role: ")
    admin_pw2 = getpass.getpass("Confirm password for 'admin' role: ")
    if not hmac.compare_digest(admin_pw, admin_pw2):
        print("[-] Error: Admin passwords do not match.", file=sys.stderr)
        return 1

    auditor_pw = getpass.getpass("Enter new password for 'auditor' role: ")
    auditor_pw2 = getpass.getpass("Confirm password for 'auditor' role: ")
    if not hmac.compare_digest(auditor_pw, auditor_pw2):
        print("[-] Error: Auditor passwords do not match.", file=sys.stderr)
        return 1

    if hmac.compare_digest(admin_pw, auditor_pw):
        print("[-] Error: Admin and Auditor passwords must be distinct.", file=sys.stderr)
        return 1

    try:
        users_payload = {
            "version": "3.0.0",
            "generated_utc": utc_now_iso(),
            "kdf": f"pbkdf2_hmac_{PBKDF2_ALGORITHM}",
            "users": {
                "admin": create_user_record(admin_pw, role="Admin"),
                "auditor": create_user_record(auditor_pw, role="Auditor"),
            },
        }
    except PortalConfigurationError as exc:
        print(f"[-] Validation Error: {exc}", file=sys.stderr)
        return 1

    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(json.dumps(users_payload, indent=2), encoding="utf-8")
    print(f"[+] Saved salted PBKDF2 credentials to: {target_path}")
    return 0


def run_self_test() -> int:
    """
    Executes an automated, synthetic validation suite against an ephemeral
    127.0.0.1 portal instance to verify:
      - Normal port validation vs. explicit ephemeral port binding
      - HTTP Basic Authentication & constant-time verification
      - Session login (/login), session cookie authentication, and CSRF token issuance
      - Session logout (/logout) rejection on missing or incorrect X-CSRF-Token
      - Session logout (/logout) success and server-side session revocation
      - Role-based access control (Admin vs. Auditor)
      - Path traversal blocks, route allowlisting, and missing-file handling
      - Security headers and credential-free audit logging
    """
    print("[*] Running AD-Sentinel Portal self-test suite...")
    with tempfile.TemporaryDirectory(prefix="ad_sentinel_portal_test_") as tmp_dir:
        base = Path(tmp_dir)
        logs_dir = base / "Logs"
        logs_dir.mkdir(parents=True, exist_ok=True)

        # 1. Verify normal PortalConfig rejects port 0, out-of-range ports, and non-loopback hosts
        for invalid_port in (0, -1, 65536):
            try:
                PortalConfig(output_dir=base, logs_dir=logs_dir, port=invalid_port)
                raise AssertionError(f"PortalConfig failed to reject invalid port {invalid_port}")
            except PortalConfigurationError:
                pass

        try:
            PortalConfig(output_dir=base, logs_dir=logs_dir, host="0.0.0.0", port=8443)
            raise AssertionError("PortalConfig failed to reject non-loopback host 0.0.0.0")
        except PortalConfigurationError:
            pass

        synth_admin_pass = "SynthAdmin#Pass2026!"
        synth_audit_pass = "SynthAudit#Pass2026!"

        cred_store = CredentialStore.from_sources(
            credentials_file=None,
            env={
                "SENTINEL_ADMIN_PASS": synth_admin_pass,
                "SENTINEL_AUDITOR_PASS": synth_audit_pass,
            },
        )

        # 2. Verify explicit allow_ephemeral_port=True permits port 0 for testing
        cfg = PortalConfig(
            output_dir=base,
            logs_dir=logs_dir,
            host="127.0.0.1",
            port=0,
            tls_enabled=False,
            allow_ephemeral_port=True,
        )

        server = SentinelPortalServer(cfg, cred_store)
        actual_port = server.server_address[1]
        assert 1 <= actual_port <= 65535, f"Expected valid ephemeral port, got {actual_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def basic_hdr(u: str, p: str) -> dict[str, str]:
            tok = base64.b64encode(f"{u}:{p}".encode("utf-8")).decode("ascii")
            return {"Authorization": f"Basic {tok}"}

        def request(
            method: str,
            path: str,
            headers: dict[str, str] | None = None,
            body: bytes | None = None,
        ) -> tuple[int, dict[str, str], bytes]:
            conn = http.client.HTTPConnection("127.0.0.1", actual_port, timeout=5)
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            resp_body = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            status = resp.status
            conn.close()
            return status, hdrs, resp_body

        try:
            # 3. Unauthenticated request -> 401
            st, hdrs, _ = request("GET", "/")
            assert st == 401, f"Expected 401 for unauthenticated request, got {st}"
            assert "www-authenticate" in hdrs, "Missing WWW-Authenticate header on 401"

            # 4. Invalid Basic credentials -> 401
            st, _, _ = request("GET", "/", basic_hdr("admin", "WrongPassword123!"))
            assert st == 401, f"Expected 401 for wrong password, got {st}"

            # 5. Missing dashboard file before scan runs -> 404
            st, _, _ = request("GET", "/", basic_hdr("auditor", synth_audit_pass))
            assert st == 404, f"Expected 404 when dashboard file is missing, got {st}"

            # Create synthetic dashboard and assessment JSON
            cfg.dashboard_path.write_text("<html><body>Dashboard OK</body></html>", encoding="utf-8")
            cfg.latest_json_path.write_text('{"Assessment":{"LegacyScore":100}}', encoding="utf-8")

            # 6. Auditor allowed on / and /Sentinel_Assessment_Latest.json -> 200 + Security Headers
            st, hdrs, body = request("GET", "/", basic_hdr("auditor", synth_audit_pass))
            assert st == 200 and b"Dashboard OK" in body, f"Auditor failed on /: {st}"
            for required_hdr in (
                "content-security-policy",
                "x-frame-options",
                "x-content-type-options",
                "referrer-policy",
                "cache-control",
            ):
                assert required_hdr in hdrs, f"Missing security header: {required_hdr}"

            st, _, body = request("GET", "/Sentinel_Assessment_Latest.json", basic_hdr("auditor", synth_audit_pass))
            assert st == 200 and b"LegacyScore" in body, f"Auditor failed on JSON: {st}"

            # 7. Auditor blocked on /api/admin/audit-log & /api/admin/security-status -> 403 RBAC enforced
            st, _, _ = request("GET", "/api/admin/audit-log", basic_hdr("auditor", synth_audit_pass))
            assert st == 403, f"Expected 403 for Auditor on admin audit-log, got {st}"

            st, _, _ = request("GET", "/api/admin/security-status", basic_hdr("auditor", synth_audit_pass))
            assert st == 403, f"Expected 403 for Auditor on admin security-status, got {st}"

            # 8. Admin allowed on /api/admin/audit-log and /api/admin/security-status -> 200
            st, _, body = request("GET", "/api/admin/audit-log", basic_hdr("admin", synth_admin_pass))
            assert st == 200 and b"portal_access_audit" in body, f"Admin failed on audit-log: {st}"

            st, _, body = request("GET", "/api/admin/security-status", basic_hdr("admin", synth_admin_pass))
            assert st == 200 and b"PBKDF2-HMAC-SHA256" in body, f"Admin failed on security-status: {st}"

            # 9. Path traversal & unallowed files -> 400 / 404
            st, _, _ = request("GET", "/../config/sentinel.config.json", basic_hdr("admin", synth_admin_pass))
            assert st == 400, f"Expected 400 on traversal '..', got {st}"

            st, _, _ = request("GET", "/%2e%2e/secret.txt", basic_hdr("admin", synth_admin_pass))
            assert st == 400, f"Expected 400 on encoded traversal, got {st}"

            st, _, _ = request("GET", "/config/sentinel.config.json", basic_hdr("admin", synth_admin_pass))
            assert st == 404, f"Expected 404 on non-allowlisted path, got {st}"

            # 10. Disallowed mutation methods -> 405
            st, _, _ = request("DELETE", "/", basic_hdr("admin", synth_admin_pass))
            assert st == 405, f"Expected 405 on DELETE, got {st}"

            # 11. Session login (/login) with wrong password -> 401
            bad_form = urllib.parse.urlencode({"username": "admin", "password": "BadPassword!"}).encode("utf-8")
            st, _, _ = request(
                "POST",
                "/login",
                headers={"Content-Type": "application/x-www-form-urlencoded", "Content-Length": str(len(bad_form))},
                body=bad_form,
            )
            assert st == 401, f"Expected 401 on failed form login, got {st}"

            # 12. Session login (/login) with valid credentials -> 303 + Set-Cookie + X-CSRF-Token
            good_form = urllib.parse.urlencode({"username": "admin", "password": synth_admin_pass}).encode("utf-8")
            st, login_hdrs, _ = request(
                "POST",
                "/login",
                headers={"Content-Type": "application/x-www-form-urlencoded", "Content-Length": str(len(good_form))},
                body=good_form,
            )
            assert st == 303, f"Expected 303 on successful form login, got {st}"
            set_cookie_hdr = login_hdrs.get("set-cookie", "")
            csrf_token = login_hdrs.get("x-csrf-token", "")
            assert "sentinel_session=" in set_cookie_hdr and "httponly" in set_cookie_hdr.lower(), (
                "Missing HttpOnly sentinel_session cookie on login"
            )
            assert len(csrf_token) == 64, "Missing or invalid X-CSRF-Token header on login"

            cookie_pair = set_cookie_hdr.split(";", 1)[0]
            session_headers = {"Cookie": cookie_pair}

            # 13. Access protected route using session cookie only -> 200
            st, _, body = request("GET", "/", headers=session_headers)
            assert st == 200 and b"Dashboard OK" in body, f"Session cookie authentication failed: {st}"

            # 14. POST /logout WITHOUT X-CSRF-Token header -> 403 Forbidden (Regression test for Bug #2)
            st, _, _ = request("POST", "/logout", headers=session_headers)
            assert st == 403, f"Expected 403 when X-CSRF-Token header is missing on /logout, got {st}"

            # 15. POST /logout with INCORRECT X-CSRF-Token header -> 403 Forbidden
            st, _, _ = request(
                "POST",
                "/logout",
                headers={**session_headers, "X-CSRF-Token": "0" * 64},
            )
            assert st == 403, f"Expected 403 when X-CSRF-Token header is wrong on /logout, got {st}"

            # Confirm session is still active after rejected CSRF attempts
            st, _, _ = request("GET", "/api/health", headers=session_headers)
            assert st == 200, f"Session should still be active after rejected logout attempts, got {st}"

            # 16. POST /logout with VALID X-CSRF-Token header -> 200 OK
            st, _, body = request(
                "POST",
                "/logout",
                headers={**session_headers, "X-CSRF-Token": csrf_token},
            )
            assert st == 200 and b"logged_out" in body, f"Expected 200 on valid CSRF logout, got {st}"

            # 17. Replay revoked session cookie after logout -> 401 Unauthorized
            st, _, _ = request("GET", "/", headers=session_headers)
            assert st == 401, f"Expected 401 when replaying revoked session cookie, got {st}"

            # 18. Verify Audit Log exists and never leaked passwords, session tokens, or Authorization headers
            assert cfg.portal_audit_log_path.is_file(), "Audit log was not created"
            log_text = cfg.portal_audit_log_path.read_text(encoding="utf-8")
            assert synth_admin_pass not in log_text, "CRITICAL: Admin password leaked in audit log!"
            assert synth_audit_pass not in log_text, "CRITICAL: Auditor password leaked in audit log!"
            assert "Basic " not in log_text, "CRITICAL: Raw Authorization header leaked in audit log!"
            assert csrf_token not in log_text, "CRITICAL: CSRF token leaked in audit log!"
            session_val = cookie_pair.split("=", 1)[1]
            assert session_val not in log_text, "CRITICAL: Session token leaked in audit log!"

            log_lines = [json.loads(line) for line in log_text.splitlines() if line.strip()]
            assert len(log_lines) >= 16, f"Expected >= 16 audit log entries, found {len(log_lines)}"

        finally:
            server.shutdown()
            server.server_close()

    print("[+] All 18 self-test assertions (including ephemeral port & CSRF regression checks) passed!")
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="AD-Sentinel 3.0 Protected Localhost Security Governance Portal"
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to config/sentinel.config.json",
    )
    parser.add_argument(
        "--credentials-file",
        type=Path,
        default=None,
        help="Path to salted PBKDF2 credentials JSON (default: config/portal_users.json)",
    )
    parser.add_argument(
        "--init-credentials",
        action="store_true",
        help="Interactively initialize salted PBKDF2 credentials for admin and auditor and exit",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback address to bind (strictly restricted to 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8443,
        help="Localhost TCP port to bind (1-65535, default: 8443)",
    )
    parser.add_argument(
        "--tls-cert",
        type=Path,
        default=None,
        help="Path to PEM TLS certificate file for HTTPS on port 8443",
    )
    parser.add_argument(
        "--tls-key",
        type=Path,
        default=None,
        help="Path to PEM TLS private key file for HTTPS on port 8443",
    )
    parser.add_argument(
        "--allow-plaintext-loopback",
        action="store_true",
        help="Explicitly allow HTTP on 127.0.0.1 without TLS certificates for local lab testing",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in automated validation tests and exit",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.self_test:
        return run_self_test()

    try:
        portal_cfg = PortalConfig.from_sentinel_config(
            config_path=args.config,
            host=args.host,
            port=args.port,
            credentials_path=args.credentials_file,
            tls_enabled=bool(args.tls_cert and args.tls_key),
            allow_ephemeral_port=False,
        )
    except PortalConfigurationError as exc:
        print(f"[-] Configuration Error: {exc}", file=sys.stderr)
        return 1

    if args.init_credentials:
        return initialize_credentials_interactive(portal_cfg.credentials_path)

    # Enforce transport security: require TLS cert/key on port 8443 unless explicitly opted into loopback HTTP
    tls_context: ssl.SSLContext | None = None
    if args.tls_cert or args.tls_key:
        if not (args.tls_cert and args.tls_key):
            print("[-] Error: Both --tls-cert and --tls-key must be provided for HTTPS.", file=sys.stderr)
            return 1
        try:
            tls_context = create_tls_context(args.tls_cert, args.tls_key)
        except (PortalConfigurationError, ssl.SSLError, OSError) as exc:
            print(f"[-] TLS Initialization Error: {exc}", file=sys.stderr)
            return 1
    elif not args.allow_plaintext_loopback:
        print(
            "[-] Transport Security Interlock: Port 8443 does not automatically encrypt traffic without TLS.\n"
            "    Provide --tls-cert and --tls-key for HTTPS, or pass --allow-plaintext-loopback\n"
            "    to explicitly run over local loopback (127.0.0.1) during lab development.",
            file=sys.stderr,
        )
        return 1

    try:
        cred_store = CredentialStore.from_sources(credentials_file=portal_cfg.credentials_path)
    except PortalConfigurationError as exc:
        print(f"[-] Authentication Setup Error: {exc}", file=sys.stderr)
        return 1

    server = SentinelPortalServer(portal_cfg, cred_store)
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)

    scheme = "https" if tls_context is not None else "http"
    print(f"[+] AD-Sentinel Governance Portal listening on {scheme}://{portal_cfg.host}:{portal_cfg.port}")
    print(f"    Dashboard file : {portal_cfg.dashboard_path}")
    print(f"    Assessment JSON: {portal_cfg.latest_json_path}")
    print(f"    Audit log path : {portal_cfg.portal_audit_log_path}")
    print("    Roles enabled  : Admin, Auditor (Strictly Read-Only)")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down AD-Sentinel Governance Portal...")
    finally:
        server.server_close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
