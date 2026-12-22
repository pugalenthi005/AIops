"""Simulated local web/api/db target service for AIOps rehearsal (NOT a production app)."""
from __future__ import annotations

import os
import sqlite3
import tempfile

from flask import Flask, jsonify

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEMO_DB_PATH = os.environ.get(
    "AIOPS_DEMO_DB",
    os.path.join(tempfile.gettempdir(), "aiops_demo_target.db"),
)
FAULT_FILE = os.environ.get(
    "AIOPS_DEMO_FAULT_FILE",
    os.path.join(BASE_DIR, "logs", "demo_fault.mode"),
)


def _read_fault() -> str:
    try:
        with open(FAULT_FILE, "r", encoding="utf-8") as fh:
            return fh.read().strip().lower()
    except FileNotFoundError:
        return ""
    except OSError:
        return ""


def create_app() -> Flask:
    app = Flask(__name__)

    @app.get("/")
    def web_root():
        fault = _read_fault()
        if fault == "web_fail":
            return "web_fault_injected (simulated service)\n", 503, {"Content-Type": "text/plain; charset=utf-8"}
        if fault == "web_bad_body":
            return "unexpected_body (simulated service)\n", 200, {"Content-Type": "text/plain; charset=utf-8"}
        return "AIOPS_DEMO_WEB_OK (simulated service)\n", 200, {"Content-Type": "text/plain; charset=utf-8"}

    @app.get("/api/health/live")
    def api_live():
        if _read_fault() == "api_fail":
            return jsonify({"ok": False, "error": "api_fault_injected", "simulated": True}), 503
        return jsonify({"ok": True, "service": "demo_api", "simulated": True}), 200

    @app.get("/api/health/db")
    def api_db():
        if _read_fault() == "db_fail":
            return jsonify({"ok": False, "error": "db_fault_injected", "simulated": True}), 503
        conn = None
        try:
            conn = sqlite3.connect(DEMO_DB_PATH, timeout=1.0)
            row = conn.execute("SELECT 1").fetchone()
            if not row or row[0] != 1:
                return jsonify({"ok": False, "db": "bad_result", "simulated": True}), 503
            return jsonify({"ok": True, "db": "ok", "simulated": True}), 200
        except sqlite3.Error as exc:
            return jsonify({"ok": False, "db": "error", "detail": type(exc).__name__, "simulated": True}), 503
        finally:
            if conn is not None:
                conn.close()

    return app


if __name__ == "__main__":
    host = os.environ.get("AIOPS_DEMO_HOST", "127.0.0.1")
    port = int(os.environ.get("AIOPS_DEMO_PORT", "8080"))
    print(
        f"[demo_target] SIMULATED local service starting on http://{host}:{port} (rehearsal only)",
        flush=True,
    )
    create_app().run(host=host, port=port, debug=False, use_reloader=False, threaded=True)
