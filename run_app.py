#!/usr/bin/env python3
"""Start the AD-Sentinel application.

    python run_app.py --demo              Synthetic demo. No directory and no passwords needed.
    python run_app.py --demo --reset      Same, rebuilt from scratch (use before a presentation).
    python run_app.py                     Real mode: uses config/sentinel.config.json and config/portal_users.json.
    python run_app.py --init-credentials  Create the admin and auditor passwords (stored only as salted hashes).

The application only listens on 127.0.0.1 and never changes Active Directory.
"""
from __future__ import annotations

import argparse
import sys
import webbrowser
from pathlib import Path

if sys.version_info < (3, 10):
    sys.exit("AD-Sentinel needs Python 3.10 or newer. Download it from https://www.python.org/downloads/")

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from app.server import AppServer, build_context  # noqa: E402
from portal.sentinel_portal import PortalConfigurationError, initialize_credentials_interactive  # noqa: E402

DEFAULT_PORT = 8765


def start_server(args: argparse.Namespace, config_path: Path) -> tuple[AppServer, object]:
    """Bind to the requested port, or to the first free port from 8765 to 8774 when none was given."""
    ports = [args.port] if args.port else list(range(DEFAULT_PORT, DEFAULT_PORT + 10))
    last_error: OSError | None = None
    for port in ports:
        try:
            context = build_context(ROOT, demo=args.demo, port=port, config_path=config_path,
                                    ai_enabled=False if args.no_ai else None)
            return AppServer(context), context
        except OSError as exc:
            last_error = exc
    raise OSError(f"no free port among {ports[0]}-{ports[-1]} ({last_error})")


def main() -> int:
    parser = argparse.ArgumentParser(description="AD-Sentinel application server (loopback only)")
    parser.add_argument("--demo", action="store_true", help="run with built-in synthetic data")
    parser.add_argument("--reset", action="store_true", help="demo only: rebuild the synthetic database")
    parser.add_argument("--port", type=int, default=None, help=f"local port (default: first free from {DEFAULT_PORT})")
    parser.add_argument("--config", type=Path, default=None, help="path to sentinel.config.json")
    parser.add_argument("--no-ai", action="store_true", help="never call the local model; use rule-based summaries only")
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser window")
    parser.add_argument("--init-credentials", action="store_true", help="create admin and auditor passwords, then exit")
    args = parser.parse_args()

    config_path = args.config or ROOT / "config" / "sentinel.config.json"
    if args.init_credentials:
        return initialize_credentials_interactive(config_path.parent / "portal_users.json")

    if args.demo and args.reset:
        demo_db = ROOT / "demo" / "data" / "ad-sentinel-demo.sqlite"
        if demo_db.is_file():
            demo_db.unlink()
            print("[*] Demo data reset.")

    try:
        server, context = start_server(args, config_path)
    except PortalConfigurationError as exc:
        print(f"[-] {exc}\n    To look around with synthetic data instead, run: python run_app.py --demo", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"[-] Could not start the server: {exc}. Try a different port, for example --port 8790.", file=sys.stderr)
        return 1

    base = f"http://127.0.0.1:{context.port}"
    print(f"[+] AD-Sentinel is running at {base}")
    print("    Keep this window open. Press Ctrl+C to stop.")
    if context.startup_note:
        print(f"    {context.startup_note}")
    if args.demo:
        print("    Synthetic demo data only. Nothing here comes from a real directory.")
        links = {role: f"{base}/demo-login?token={token}" for token, (_, role) in context.demo_tokens.items()}
        print(f"    Administrator sign-in : {links['Admin']}")
        print(f"    Auditor (read-only)   : {links['Auditor']}")
        print("    These links work only while this window is open.")
        if not args.no_browser:
            try:
                webbrowser.open(links["Admin"])
            except webbrowser.Error:
                print("    Could not open a browser automatically. Copy the administrator link above.")
    else:
        print("    Sign in with the admin or auditor password created with --init-credentials.")
        if not args.no_browser:
            try:
                webbrowser.open(f"{base}/login")
            except webbrowser.Error:
                pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
