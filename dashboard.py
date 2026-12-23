#!/usr/bin/env python3
"""Local read-only Flask dashboard for the AIOps lab (Milestone 3).

Reads SQLite via a read-only URI connection (`mode=ro` + `PRAGMA query_only=ON`).
The only mutating operation is proxying authenticated operator ticket closure
(`POST /api/tickets/<id>/close`) to a validated loopback ingest API when both
services are verified to target the same live database.

Never modifies core modules/schemas, never reads config/tokens.json, and never
persists or logs operator tokens.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import sys
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from flask import Flask, Response, jsonify, render_template_string, request

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import evaluator as lab_evaluator  # read-only reuse of EvalConfig & is_sample_fresh
try:
    import predictor as lab_predictor  # read-only OLS baseline predictor
except Exception as _pred_exc:
    lab_predictor = None  # type: ignore[assignment]
    _PREDICTOR_IMPORT_ERROR: str | None = f"{type(_pred_exc).__name__}: {_pred_exc}"
else:
    _PREDICTOR_IMPORT_ERROR = None

DEFAULT_DB_PATH = BASE_DIR / "data" / "monitor.db"
DEFAULT_API_URL = "http://127.0.0.1:5000"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5050

# demo_target.py defaults (explicitly tagged SIMULATED_SERVICE when matched).
DEFAULT_SIMULATED_PROBE_ORIGINS = frozenset(
    {
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://[::1]:8080",
    }
)

PROBE_LAYERS = ("gateway", "web", "api", "db")
WINDOW_SECONDS: dict[str, float | None] = {
    "15m": 15 * 60.0,
    "1h": 60 * 60.0,
    "6h": 6 * 3600.0,
    "24h": 24 * 3600.0,
    "all": None,
}
DATA_MODES = ("auto", "live", "experimental", "replay", "simulated", "unknown")
MAX_SERIES_POINTS = 240
MAX_TICKETS = 100
MAX_NOTIFICATIONS = 100
CYCLE_REF_RE = re.compile(r"\bcycle=([A-Za-z0-9_.-]+)")


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise HTTPError(req.full_url, code, f"unexpected redirect ({code})", headers, fp)


# Disable ambient HTTP_PROXY/HTTPS_PROXY/ALL_PROXY and disallow redirects.
_HTTP_OPENER = build_opener(ProxyHandler({}), _NoRedirectHandler())


def validate_loopback_host(raw_host: str, port: int | None = None) -> str:
    """Validate that a bind or target host resolves strictly to loopback addresses."""
    if not isinstance(raw_host, str):
        raise ValueError("host must be a string")
    host = raw_host.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or any(ch.isspace() or ch in "/\\@?#" for ch in host):
        raise ValueError(f"invalid loopback host: {raw_host!r}")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if host.lower() != "localhost":
            raise ValueError(f"non-loopback host rejected: {raw_host!r}")
        try:
            infos = socket.getaddrinfo(host, port or None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"cannot resolve localhost: {exc}") from exc
        if not infos:
            raise ValueError("localhost resolved to zero addresses")
        for info in infos:
            resolved = str(info[4][0]).split("%", 1)[0]
            try:
                rip = ipaddress.ip_address(resolved)
            except ValueError as exc:
                raise ValueError(f"localhost resolved to invalid address {resolved!r}") from exc
            if not rip.is_loopback:
                raise ValueError(f"localhost resolved to non-loopback address {resolved!r}")
        return "localhost"

    if not ip.is_loopback:
        raise ValueError(f"non-loopback IP address rejected: {raw_host!r}")
    return str(ip)


def validate_loopback_url(raw_url: str) -> str:
    """Validate an http(s) base URL targeting a loopback host with no credentials/query."""
    if not isinstance(raw_url, str):
        raise ValueError("API URL must be a string")
    url = raw_url.strip().rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"API URL scheme must be http or https: {raw_url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("API URL must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("API URL must not contain query or fragment")
    if not parsed.hostname:
        raise ValueError(f"API URL missing host: {raw_url!r}")
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"API URL port out of range: {port}")
    host_norm = validate_loopback_host(parsed.hostname, port=port)
    netloc = f"[{host_norm}]" if ":" in host_norm else host_norm
    if port is not None:
        netloc = f"{netloc}:{port}"
    path = parsed.path.rstrip("/")
    return f"{parsed.scheme}://{netloc}{path}"


def _url_origin(raw_url: str | None) -> str | None:
    if not raw_url:
        return None
    try:
        parsed = urlparse(str(raw_url).strip())
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        host = parsed.hostname.lower()
        if ":" in host:
            host = f"[{host}]"
        port = parsed.port
        if port is None:
            port = 443 if parsed.scheme == "https" else 80
        return f"{parsed.scheme.lower()}://{host}:{port}"
    except Exception:
        return None


def _normalize_simulated_origins(
    urls: list[str] | tuple[str, ...] | None,
    use_defaults: bool = True,
) -> frozenset[str]:
    origins: set[str] = set()
    if use_defaults:
        for u in DEFAULT_SIMULATED_PROBE_ORIGINS:
            o = _url_origin(u)
            if o:
                origins.add(o)
    for u in urls or ():
        o = _url_origin(u)
        if o:
            origins.add(o)
    return frozenset(origins)


def _open_readonly_db(db_path: Path) -> sqlite3.Connection:
    resolved = db_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"database not found: {resolved}")
    uri = f"file:{quote(str(resolved))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=3.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    conn.execute("PRAGMA busy_timeout = 3000;")
    return conn


def _is_under_experiments(db_path: Path) -> bool:
    try:
        resolved = db_path.resolve()
        exp_dir = (BASE_DIR / "experiments").resolve()
        try:
            resolved.relative_to(exp_dir)
            return True
        except ValueError:
            pass
        return any(part.lower() == "experiments" for part in resolved.parts[:-1])
    except Exception:
        return False


def _is_replay_path(db_path: Path) -> bool:
    try:
        resolved = db_path.resolve()
        return any(part.lower() in ("replay", "replays") for part in resolved.parts[:-1]) or (
            "replay" in resolved.stem.lower()
        )
    except Exception:
        return False


def _is_canonical_live_db(db_path: Path) -> bool:
    try:
        return db_path.resolve() == DEFAULT_DB_PATH.resolve()
    except Exception:
        return False


def _classify_db_provenance(configured_mode: str, db_path: Path) -> tuple[str, str]:
    """Classify DB provenance from location and explicit mode (never from device IDs)."""
    if _is_under_experiments(db_path):
        return "EXPERIMENTAL", "Database path is inside an experiments directory (closure disabled)"
    if _is_replay_path(db_path):
        return "REPLAY", "Database path indicates replay data (closure disabled)"
    if configured_mode == "experimental":
        return "EXPERIMENTAL", "Explicitly marked experimental (--data-mode experimental)"
    if configured_mode == "replay":
        return "REPLAY", "Explicitly marked replay (--data-mode replay)"
    if configured_mode == "simulated":
        return "SIMULATED", "Explicitly marked simulated (--data-mode simulated)"
    if configured_mode == "unknown":
        return "UNKNOWN", "Explicitly marked unknown (--data-mode unknown)"
    if configured_mode == "live":
        return "LIVE", "Explicitly marked live (--data-mode live)"
    # auto mode
    if _is_canonical_live_db(db_path):
        return (
            "LIVE",
            "Canonical prototype DB path (data/monitor.db); individual probe targets may still be simulated services",
        )
    return (
        "UNKNOWN",
        "Non-canonical DB path under --data-mode auto; provenance is unknown (closure disabled)",
    )


def _eval_row_freshness(
    row: dict[str, Any] | None,
    now_ts: float,
    cfg: lab_evaluator.EvalConfig,
) -> dict[str, Any]:
    """Evaluate sample freshness strictly using evaluator.is_sample_fresh."""
    if row is None:
        return {
            "state": "NO_DATA",
            "is_fresh": False,
            "reason": "no_row",
            "receipt_age_s": None,
            "estimated_age_s": None,
            "heartbeat_expired": False,
            "is_delayed": False,
            "delay_reason": None,
        }

    recv_raw = row.get("received_at")
    send_delay = row.get("send_delay_s")
    is_delayed = bool(row.get("is_delayed", 0))
    delay_reason = row.get("delay_reason")
    try:
        recv = float(recv_raw)
    except (TypeError, ValueError):
        return {
            "state": "UNAVAILABLE",
            "is_fresh": False,
            "reason": "invalid_received_at",
            "receipt_age_s": None,
            "estimated_age_s": None,
            "heartbeat_expired": True,
            "is_delayed": is_delayed,
            "delay_reason": delay_reason,
        }

    if not math.isfinite(recv):
        return {
            "state": "UNAVAILABLE",
            "is_fresh": False,
            "reason": "non_finite_received_at",
            "receipt_age_s": None,
            "estimated_age_s": None,
            "heartbeat_expired": True,
            "is_delayed": is_delayed,
            "delay_reason": delay_reason,
        }

    is_fresh, est_age, _ = lab_evaluator.is_sample_fresh(
        recv, send_delay, is_delayed, now_ts, cfg
    )
    receipt_age = max(0.0, now_ts - recv)
    finite_est = round(est_age, 1) if math.isfinite(est_age) else None
    future_skew = (recv - now_ts) > cfg.max_future_skew_s
    hb_expired = (
        future_skew
        or receipt_age >= cfg.heartbeat_timeout_s
        or (math.isfinite(est_age) and est_age >= cfg.heartbeat_timeout_s)
    )

    if is_fresh:
        return {
            "state": "FRESH",
            "is_fresh": True,
            "reason": "within_evaluator_window",
            "receipt_age_s": round(receipt_age, 1),
            "estimated_age_s": finite_est,
            "heartbeat_expired": False,
            "is_delayed": False,
            "delay_reason": None,
        }

    if is_delayed:
        reason = f"delayed:{delay_reason or 'flag'}"
    elif future_skew:
        reason = "future_clock_skew"
    elif math.isfinite(est_age) and est_age > cfg.max_sample_age_s:
        reason = f"age_exceeded({est_age:.1f}s>{cfg.max_sample_age_s:.1f}s)"
    elif recv > now_ts:
        reason = "future_timestamp"
    else:
        reason = "failed_evaluator_freshness"

    return {
        "state": "STALE",
        "is_fresh": False,
        "reason": reason,
        "receipt_age_s": round(receipt_age, 1),
        "estimated_age_s": finite_est,
        "heartbeat_expired": hb_expired,
        "is_delayed": is_delayed,
        "delay_reason": delay_reason,
    }


def _metric_state(value: Any, row_freshness: dict[str, Any], *, extra_unavailable_reason: str | None = None) -> dict[str, Any]:
    if row_freshness["state"] == "NO_DATA":
        return {"state": "NO_DATA", "reason": "no_data", "row_freshness": "NO_DATA"}
    if extra_unavailable_reason is not None:
        return {
            "state": "UNAVAILABLE",
            "reason": extra_unavailable_reason,
            "row_freshness": row_freshness["state"],
        }
    try:
        fv = float(value)
    except (TypeError, ValueError):
        return {
            "state": "UNAVAILABLE",
            "reason": "value_missing",
            "row_freshness": row_freshness["state"],
        }
    if not math.isfinite(fv):
        return {
            "state": "UNAVAILABLE",
            "reason": "value_non_finite",
            "row_freshness": row_freshness["state"],
        }
    return {
        "state": row_freshness["state"],
        "reason": row_freshness["reason"],
        "row_freshness": row_freshness["state"],
    }


def _downsample(points: list[dict[str, Any]], max_points: int = MAX_SERIES_POINTS) -> list[dict[str, Any]]:
    if len(points) <= max_points:
        return points
    if max_points <= 2:
        return [points[0], points[-1]]
    step = (len(points) - 1) / (max_points - 1)
    idxs = sorted({min(len(points) - 1, round(i * step)) for i in range(max_points)})
    return [points[i] for i in idxs]


def _check_api_health(api_url: str, timeout_s: float = 1.0) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        safe_base = validate_loopback_url(api_url)
    except ValueError as exc:
        return {
            "reachable": False,
            "status_code": None,
            "latency_ms": 0.0,
            "url": api_url,
            "payload": None,
            "error": f"invalid_loopback_url: {exc}",
        }
    url = f"{safe_base}/healthz"
    req = Request(url, method="GET", headers={"Accept": "application/json"})
    try:
        with _HTTP_OPENER.open(req, timeout=timeout_s) as resp:
            raw = resp.read(4096).decode("utf-8", errors="replace")
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
            payload: Any = None
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                payload = None
            ok_db = (
                200 <= resp.status < 300
                and isinstance(payload, dict)
                and payload.get("ok") is True
                and payload.get("db") == "ok"
            )
            return {
                "reachable": ok_db,
                "status_code": int(resp.status),
                "latency_ms": elapsed_ms,
                "url": url,
                "payload": payload if isinstance(payload, dict) else None,
                "error": None if ok_db else "unhealthy_payload",
            }
    except HTTPError as exc:
        return {
            "reachable": False,
            "status_code": int(exc.code),
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 1),
            "url": url,
            "payload": None,
            "error": f"http_{exc.code}",
        }
    except Exception as exc:
        return {
            "reachable": False,
            "status_code": None,
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 1),
            "url": url,
            "payload": None,
            "error": f"{type(exc).__name__}",
        }


def _safe_samefile(a: Path, b: Path) -> bool:
    try:
        if not a.is_file() or not b.is_file():
            return False
        return os.path.samefile(a, b)
    except OSError:
        return False


def _evaluate_close_gate(
    *,
    db_path: Path,
    db_provenance: str,
    api_db_path: Path | None,
    api_health: dict[str, Any],
) -> dict[str, Any]:
    """Fail-closed gate enabling closure only for a verified same live DB."""
    if db_provenance != "LIVE":
        return {
            "enabled": False,
            "reason": f"db_provenance_{db_provenance.lower()}",
            "verification": "blocked",
            "detail": f"Ticket closure is disabled for {db_provenance} databases.",
        }
    if not api_health.get("reachable"):
        return {
            "enabled": False,
            "reason": "api_unavailable",
            "verification": "blocked",
            "detail": f"Ingest API health check failed ({api_health.get('error')}).",
        }

    payload = api_health.get("payload")
    health_db_path = payload.get("db_path") if isinstance(payload, dict) else None
    if health_db_path is not None:
        if not isinstance(health_db_path, str) or not health_db_path.strip():
            return {
                "enabled": False,
                "reason": "api_db_mismatch",
                "verification": "blocked",
                "detail": "Ingest API /healthz returned an invalid db_path.",
            }
        reported = Path(health_db_path)
        if not _safe_samefile(db_path, reported):
            return {
                "enabled": False,
                "reason": "api_db_mismatch",
                "verification": "blocked",
                "detail": "Dashboard DB and ingest API /healthz db_path do not match the same file.",
            }
        if api_db_path is not None and not _safe_samefile(db_path, api_db_path):
            return {
                "enabled": False,
                "reason": "configured_api_db_mismatch",
                "verification": "blocked",
                "detail": "Configured --api-db-path does not match the dashboard DB.",
            }
        return {
            "enabled": True,
            "reason": "verified_same_live_db",
            "verification": "api_healthz_db_path",
            "detail": "Verified live DB matches ingest API /healthz db_path.",
        }

    # Current ingest_api.py /healthz returns {"ok": true, "db": "ok"} without db_path.
    # A manually configured --api-db-path is NOT proof of the running API's database.
    if api_db_path is not None and not _safe_samefile(db_path, api_db_path):
        return {
            "enabled": False,
            "reason": "api_db_mismatch",
            "verification": "blocked",
            "detail": "Dashboard DB and configured --api-db-path do not refer to the same file.",
        }
    return {
        "enabled": False,
        "reason": "unverified_api_db",
        "verification": "blocked",
        "detail": (
            "Ingest API /healthz does not report verifiable database identity; "
            "a manually configured --api-db-path is not proof of the running API's database, "
            "so ticket closure remains disabled."
        ),
    }


_PRED_MODEL_ID = "ols_linear_v1_baseline"
_PRED_MODEL_LABEL = "OLS linear trend (preliminary predictive baseline)"
_PRED_CONFIDENCE_STATUS = "UNVALIDATED_PRELIMINARY_HEURISTIC"
_PRED_STALE_STATUSES = frozenset(
    {"STALE_DATA", "SENSOR_DISCONNECTED", "INVALID_LATEST_SAMPLE", "NO_DATA"}
)


def _unavailable_predictions(
    *,
    device_id: str | None,
    error: str,
    db_provenance: str,
) -> dict[str, Any]:
    return {
        "available": False,
        "error": error,
        "model_id": _PRED_MODEL_ID,
        "model_label": _PRED_MODEL_LABEL,
        "confidence_status": _PRED_CONFIDENCE_STATUS,
        "dataset_kind": "UNKNOWN",
        "dashboard_db_provenance": db_provenance,
        "device_id": device_id,
        "thresholds": {
            "source": "unavailable",
            "explicitly_supplied": False,
            "runtime_verified": False,
            "verification_status": "UNVERIFIED_UNAVAILABLE",
            "warning": "Threshold configuration status unavailable because predictor did not run.",
        },
        "active_warnings": [],
        "active_warnings_count": 0,
        "metrics": {},
    }


def _finite_float_or_none(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        out = float(val)
    except (TypeError, ValueError, OverflowError):
        return None
    return out if math.isfinite(out) else None


def _classify_prediction_trend(slope: Any, min_slope_per_s: Any) -> str:
    s = _finite_float_or_none(slope)
    band = _finite_float_or_none(min_slope_per_s)
    if s is not None and band is not None and band > 0.0:
        if s >= band:
            return "RISING"
        if s <= -band:
            return "FALLING"
        return "STABLE"
    return "UNKNOWN"


def _classify_status_group(status: str) -> str:
    if status == "WARNING":
        return "warning"
    if status == "ALREADY_EXCEEDED":
        return "exceeded"
    if status == "OUT_OF_HORIZON":
        return "horizon"
    if status in _PRED_STALE_STATUSES:
        return "stale"
    if status == "INSUFFICIENT_DATA":
        return "insufficient"
    return "neutral"


def _enrich_predictions(raw: dict[str, Any], *, db_provenance: str) -> dict[str, Any]:
    out = dict(raw)
    out.setdefault("model_id", _PRED_MODEL_ID)
    out.setdefault("model_label", _PRED_MODEL_LABEL)
    out.setdefault("confidence_status", _PRED_CONFIDENCE_STATUS)
    out.setdefault("dataset_kind", "UNKNOWN")
    out["dashboard_db_provenance"] = db_provenance

    raw_warnings = out.get("active_warnings")
    if raw_warnings is None:
        out["active_warnings"] = []
    elif isinstance(raw_warnings, (list, tuple)):
        out["active_warnings"] = [str(item) for item in raw_warnings]
    else:
        return _unavailable_predictions(
            device_id=out.get("device_id") if isinstance(out.get("device_id"), str) else None,
            error="invalid_predictor_active_warnings_payload",
            db_provenance=db_provenance,
        )
    out["active_warnings_count"] = len(out["active_warnings"])

    thr = out.get("thresholds")
    if not isinstance(thr, dict):
        out["thresholds"] = {
            "source": "unknown",
            "explicitly_supplied": False,
            "runtime_verified": False,
            "verification_status": "UNVERIFIED_UNKNOWN",
            "warning": "Threshold configuration verification status missing from predictor output.",
        }
    else:
        thr_copy = dict(thr)
        thr_copy["runtime_verified"] = bool(thr_copy.get("runtime_verified", False))
        thr_copy["explicitly_supplied"] = bool(thr_copy.get("explicitly_supplied", False))
        thr_copy.setdefault("verification_status", "UNVERIFIED_UNKNOWN")
        out["thresholds"] = thr_copy

    raw_metrics = out.get("metrics")
    if not isinstance(raw_metrics, dict):
        return _unavailable_predictions(
            device_id=out.get("device_id") if isinstance(out.get("device_id"), str) else None,
            error="invalid_predictor_metrics_payload",
            db_provenance=db_provenance,
        )

    enriched: dict[str, dict[str, Any]] = {}
    for mid, m in raw_metrics.items():
        if not isinstance(m, dict):
            continue
        mc = dict(m)
        status = str(mc.get("status") or "NO_DATA")
        mc["status"] = status
        mc["status_group"] = _classify_status_group(status)
        mc["trend"] = _classify_prediction_trend(mc.get("slope"), mc.get("min_slope_per_s"))

        eta = _finite_float_or_none(mc.get("eta_s"))
        eta_valid = eta is not None and eta > 0.0
        if status == "WARNING" and eta_valid:
            mc["eta_display_kind"] = "ACTIONABLE"
            mc["display_eta_s"] = round(eta, 2)
        elif status == "OUT_OF_HORIZON" and eta_valid:
            mc["eta_display_kind"] = "OUT_OF_HORIZON"
            mc["display_eta_s"] = round(eta, 2)
        elif status == "ALREADY_EXCEEDED":
            mc["eta_display_kind"] = "ALREADY_EXCEEDED"
            mc["display_eta_s"] = None
        else:
            mc["eta_display_kind"] = "SUPPRESSED"
            mc["display_eta_s"] = None
        enriched[str(mid)] = mc

    out["metrics"] = enriched
    return out


def _collect_predictions(
    *,
    db_path: Path,
    selected_device: str | None,
    now_ts: float,
    eval_cfg: lab_evaluator.EvalConfig,
    db_provenance: str,
) -> dict[str, Any]:
    if not selected_device:
        return _unavailable_predictions(
            device_id=None,
            error="no_device_selected",
            db_provenance=db_provenance,
        )
    if lab_predictor is None:
        return _unavailable_predictions(
            device_id=selected_device,
            error=_PREDICTOR_IMPORT_ERROR or "predictor_unavailable",
            db_provenance=db_provenance,
        )
    try:
        raw = lab_predictor.safe_forecast_device_from_db(
            db_path=db_path,
            device_id=selected_device,
            now_ts=now_ts,
            eval_config=eval_cfg,
            dataset_kind="UNKNOWN",
        )
        if not isinstance(raw, dict):
            return _unavailable_predictions(
                device_id=selected_device,
                error=f"invalid_predictor_return_type:{type(raw).__name__}",
                db_provenance=db_provenance,
            )
        if raw.get("available") is not True:
            return _unavailable_predictions(
                device_id=selected_device,
                error=str(raw.get("error") or "predictor_unavailable"),
                db_provenance=db_provenance,
            )
        return _enrich_predictions(raw, db_provenance=db_provenance)
    except Exception as exc:
        return _unavailable_predictions(
            device_id=selected_device,
            error=f"{type(exc).__name__}: {exc}",
            db_provenance=db_provenance,
        )


def _collect_dashboard_snapshot(
    *,
    db_path: Path,
    api_url: str,
    api_db_path: Path | None,
    data_mode: str,
    requested_device: str | None,
    default_device: str | None,
    requested_window: str,
    simulated_origins: frozenset[str],
    eval_cfg: lab_evaluator.EvalConfig,
) -> dict[str, Any]:
    now = time.time()
    conn = _open_readonly_db(db_path)
    try:
        journal_mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0])
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        required_tables = {
            "telemetry",
            "hardware_telemetry",
            "probe_cycles",
            "probe_results",
            "tickets",
            "ticket_events",
            "notification_outbox",
            "evaluator_state",
        }
        missing_tables = sorted(required_tables - tables)
        if missing_tables:
            raise RuntimeError(f"missing required tables: {missing_tables}")

        # Discover target devices (ESP32 sensors associate via target_device_id).
        dev_set: set[str] = set()
        for q in (
            "SELECT DISTINCT device_id FROM telemetry",
            "SELECT DISTINCT target_device_id FROM hardware_telemetry",
            "SELECT DISTINCT device_id FROM probe_cycles",
            "SELECT DISTINCT device_id FROM tickets",
        ):
            for r in conn.execute(q).fetchall():
                if r[0]:
                    dev_set.add(str(r[0]))
        # Exclude standalone sensor IDs from top-level targets if they only appear in tickets
        # while mapping to a target_device_id in hardware_telemetry.
        sensor_to_targets: dict[str, set[str]] = {}
        for r in conn.execute(
            "SELECT DISTINCT device_id, target_device_id FROM hardware_telemetry"
        ).fetchall():
            if r[0] and r[1]:
                sensor_to_targets.setdefault(str(r[0]), set()).add(str(r[1]))
        known_targets = sorted(d for d in dev_set if d not in sensor_to_targets or d in sensor_to_targets.get(d, set()))
        if not known_targets:
            known_targets = sorted(dev_set)

        req_dev = (requested_device or "").strip()
        if req_dev:
            selected_device: str | None = req_dev
            device_known = req_dev in known_targets
        elif default_device and default_device in known_targets:
            selected_device = default_device
            device_known = True
        elif "laptop-01" in known_targets:
            selected_device = "laptop-01"
            device_known = True
        elif known_targets:
            selected_device = known_targets[0]
            device_known = True
        else:
            selected_device = None
            device_known = False

        linked_sensor_ids: list[str] = []
        if selected_device is not None:
            linked_sensor_ids = sorted(
                r[0]
                for r in conn.execute(
                    "SELECT DISTINCT device_id FROM hardware_telemetry WHERE target_device_id = ?",
                    (selected_device,),
                ).fetchall()
                if r[0]
            )

        # Effective time window scoped to selected device only.
        max_ts_candidates: list[float] = []
        if selected_device is not None:
            for q, param in (
                ("SELECT MAX(received_at) FROM telemetry WHERE device_id = ?", selected_device),
                ("SELECT MAX(received_at) FROM hardware_telemetry WHERE target_device_id = ?", selected_device),
                ("SELECT MAX(received_at) FROM probe_cycles WHERE device_id = ?", selected_device),
            ):
                row = conn.execute(q, (param,)).fetchone()
                if row and row[0] is not None:
                    max_ts_candidates.append(float(row[0]))
        latest_dev_ts = max(max_ts_candidates) if max_ts_candidates else None

        window_key = requested_window if requested_window in (*WINDOW_SECONDS.keys(), "auto") else "auto"
        effective_window = window_key
        if window_key == "auto":
            if latest_dev_ts is not None and (now - latest_dev_ts) <= 3600.0:
                effective_window = "1h"
            else:
                effective_window = "all"
        span_s = WINDOW_SECONDS[effective_window]
        cutoff_ts = None if span_s is None else (now - span_s)

        latest_sys: dict[str, Any] | None = None
        latest_hw: dict[str, Any] | None = None
        latest_cycle: dict[str, Any] | None = None
        sys_hist_rows: list[sqlite3.Row] = []
        hw_hist_rows: list[sqlite3.Row] = []
        probe_hist_rows: list[sqlite3.Row] = []
        probe_layers: list[dict[str, Any]] = []
        devices_rows: list[dict[str, Any]] = []
        ticket_rows: list[sqlite3.Row] = []
        notif_rows: list[sqlite3.Row] = []

        if selected_device is not None:
            r = conn.execute(
                "SELECT * FROM telemetry WHERE device_id = ? ORDER BY collected_at DESC, id DESC LIMIT 1",
                (selected_device,),
            ).fetchone()
            latest_sys = dict(r) if r else None

            r = conn.execute(
                "SELECT * FROM hardware_telemetry WHERE target_device_id = ? ORDER BY collected_at DESC, id DESC LIMIT 1",
                (selected_device,),
            ).fetchone()
            latest_hw = dict(r) if r else None

            r = conn.execute(
                "SELECT * FROM probe_cycles WHERE device_id = ? ORDER BY collected_at DESC, id DESC LIMIT 1",
                (selected_device,),
            ).fetchone()
            latest_cycle = dict(r) if r else None

            if cutoff_ts is not None:
                sys_hist_rows = conn.execute(
                    """
                    SELECT collected_at, received_at, device_id, cpu, ram, disk, temp, is_delayed
                    FROM telemetry
                    WHERE device_id = ? AND collected_at >= ?
                    ORDER BY collected_at DESC, id DESC
                    LIMIT 1000
                    """,
                    (selected_device, cutoff_ts),
                ).fetchall()
                hw_hist_rows = conn.execute(
                    """
                    SELECT collected_at, received_at, device_id, target_device_id, surface, sensor_ok, raw_status, is_delayed
                    FROM hardware_telemetry
                    WHERE target_device_id = ? AND collected_at >= ?
                    ORDER BY collected_at DESC, id DESC
                    LIMIT 1000
                    """,
                    (selected_device, cutoff_ts),
                ).fetchall()
                probe_hist_rows = conn.execute(
                    """
                    SELECT pc.collected_at, pc.probe_cycle_id, pr.layer, pr.status, pr.latency_ms
                    FROM probe_cycles pc
                    JOIN probe_results pr ON pr.cycle_id = pc.id
                    WHERE pc.device_id = ? AND pc.collected_at >= ?
                    ORDER BY pc.collected_at DESC, pc.id DESC
                    LIMIT 2000
                    """,
                    (selected_device, cutoff_ts),
                ).fetchall()
            else:
                sys_hist_rows = conn.execute(
                    """
                    SELECT collected_at, received_at, device_id, cpu, ram, disk, temp, is_delayed
                    FROM telemetry
                    WHERE device_id = ?
                    ORDER BY collected_at DESC, id DESC
                    LIMIT 1000
                    """,
                    (selected_device,),
                ).fetchall()
                hw_hist_rows = conn.execute(
                    """
                    SELECT collected_at, received_at, device_id, target_device_id, surface, sensor_ok, raw_status, is_delayed
                    FROM hardware_telemetry
                    WHERE target_device_id = ?
                    ORDER BY collected_at DESC, id DESC
                    LIMIT 1000
                    """,
                    (selected_device,),
                ).fetchall()
                probe_hist_rows = conn.execute(
                    """
                    SELECT pc.collected_at, pc.probe_cycle_id, pr.layer, pr.status, pr.latency_ms
                    FROM probe_cycles pc
                    JOIN probe_results pr ON pr.cycle_id = pc.id
                    WHERE pc.device_id = ?
                    ORDER BY pc.collected_at DESC, pc.id DESC
                    LIMIT 2000
                    """,
                    (selected_device,),
                ).fetchall()

            # Latest rows per stream for selected device & its linked sensors.
            if latest_sys is not None:
                f = _eval_row_freshness(latest_sys, now, eval_cfg)
                devices_rows.append(
                    {
                        "device_id": str(latest_sys["device_id"]),
                        "target_device_id": None,
                        "stream": "system",
                        "source": str(latest_sys["source"]),
                        "device_profile": str(latest_sys["device_profile"]),
                        "session_id": str(latest_sys["session_id"]),
                        "seq": int(latest_sys["seq"]),
                        "collected_at": float(latest_sys["collected_at"]),
                        "received_at": float(latest_sys["received_at"]),
                        "send_delay_s": round(float(latest_sys["send_delay_s"]), 3),
                        "freshness": f,
                        "sensor_ok": None,
                        "raw_status": None,
                    }
                )

            hw_latest_rows = conn.execute(
                """
                SELECT h.* FROM hardware_telemetry h
                JOIN (
                    SELECT device_id, MAX(id) AS max_id
                    FROM hardware_telemetry
                    WHERE target_device_id = ?
                    GROUP BY device_id
                ) m ON h.id = m.max_id
                ORDER BY h.device_id
                """,
                (selected_device,),
            ).fetchall()
            for hr in hw_latest_rows:
                hd = dict(hr)
                f = _eval_row_freshness(hd, now, eval_cfg)
                devices_rows.append(
                    {
                        "device_id": str(hd["device_id"]),
                        "target_device_id": str(hd["target_device_id"]),
                        "stream": "hardware",
                        "source": str(hd["source"]),
                        "device_profile": str(hd["device_profile"]),
                        "session_id": str(hd["session_id"]),
                        "seq": int(hd["seq"]),
                        "collected_at": float(hd["collected_at"]),
                        "received_at": float(hd["received_at"]),
                        "send_delay_s": round(float(hd["send_delay_s"]), 3),
                        "freshness": f,
                        "sensor_ok": bool(hd["sensor_ok"]),
                        "raw_status": str(hd["raw_status"]),
                    }
                )

            if latest_cycle is not None:
                f = _eval_row_freshness(latest_cycle, now, eval_cfg)
                devices_rows.append(
                    {
                        "device_id": str(latest_cycle["device_id"]),
                        "target_device_id": None,
                        "stream": "probes",
                        "source": str(latest_cycle["source"]),
                        "device_profile": str(latest_cycle["device_profile"]),
                        "session_id": str(latest_cycle["session_id"]),
                        "seq": int(latest_cycle["seq"]),
                        "collected_at": float(latest_cycle["collected_at"]),
                        "received_at": float(latest_cycle["received_at"]),
                        "send_delay_s": round(float(latest_cycle["send_delay_s"]), 3),
                        "freshness": f,
                        "sensor_ok": None,
                        "raw_status": None,
                    }
                )

            # Tickets scoped to selected device + its linked sensor IDs.
            ticket_devs = [selected_device, *linked_sensor_ids]
            t_ph = ",".join("?" for _ in ticket_devs)
            ticket_rows = conn.execute(
                f"""
                SELECT * FROM tickets
                WHERE device_id IN ({t_ph})
                ORDER BY
                    CASE status WHEN 'OPEN' THEN 0 WHEN 'RECOVERED' THEN 1 ELSE 2 END,
                    updated_at DESC,
                    id DESC
                LIMIT ?
                """,
                (*ticket_devs, MAX_TICKETS),
            ).fetchall()

        db_provenance, db_provenance_reason = _classify_db_provenance(data_mode, db_path)

        # Build probe layer view with freshness & service provenance kept distinct.
        cycle_freshness = _eval_row_freshness(latest_cycle, now, eval_cfg)
        cycle_summary: dict[str, Any] | None = None
        if latest_cycle is not None:
            cycle_summary = {
                **latest_cycle,
                "freshness": cycle_freshness,
            }
            res_rows = conn.execute(
                "SELECT * FROM probe_results WHERE cycle_id = ?",
                (latest_cycle["id"],),
            ).fetchall()
            by_layer = {str(r["layer"]): dict(r) for r in res_rows}
        else:
            by_layer = {}

        for layer in PROBE_LAYERS:
            if latest_cycle is None:
                probe_layers.append(
                    {
                        "layer": layer,
                        "freshness": "NO_DATA",
                        "freshness_reason": "no_probe_cycle",
                        "recorded_status": None,
                        "http_status": None,
                        "latency_ms": None,
                        "error_detail": None,
                        "skip_reason": None,
                        "target_url": None,
                        "service_provenance": db_provenance,
                    }
                )
                continue
            item = by_layer.get(layer)
            if item is None:
                probe_layers.append(
                    {
                        "layer": layer,
                        "freshness": "UNAVAILABLE",
                        "freshness_reason": "missing_layer_row",
                        "recorded_status": None,
                        "http_status": None,
                        "latency_ms": None,
                        "error_detail": "missing row in latest cycle",
                        "skip_reason": None,
                        "target_url": None,
                        "service_provenance": db_provenance,
                    }
                )
                continue
            origin = _url_origin(item.get("target_url"))
            svc_prov = "SIMULATED_SERVICE" if (origin and origin in simulated_origins) else db_provenance
            rec_status = str(item["status"])
            if rec_status == "skipped":
                l_fresh = "UNAVAILABLE"
                l_reason = f"skipped:{item.get('skip_reason') or 'unknown'}"
            elif cycle_freshness["state"] == "FRESH":
                l_fresh = "FRESH"
                l_reason = cycle_freshness["reason"]
            else:
                l_fresh = cycle_freshness["state"]
                l_reason = cycle_freshness["reason"]
            probe_layers.append(
                {
                    "layer": layer,
                    "freshness": l_fresh,
                    "freshness_reason": l_reason,
                    "recorded_status": rec_status,
                    "http_status": item.get("http_status"),
                    "latency_ms": item.get("latency_ms"),
                    "error_detail": item.get("error_detail"),
                    "skip_reason": item.get("skip_reason"),
                    "target_url": item.get("target_url"),
                    "service_provenance": svc_prov,
                }
            )

        # Tickets + events + simulated service lookup from referenced probe cycles.
        ticket_counts = {"OPEN": 0, "RECOVERED": 0, "CLOSED": 0}
        tickets: list[dict[str, Any]] = []
        tids: list[int] = []
        cycle_ids_to_check: set[str] = set()
        for r in ticket_rows:
            td = dict(r)
            st = str(td["status"])
            if st in ticket_counts:
                ticket_counts[st] += 1
            m = CYCLE_REF_RE.search(str(td.get("evidence") or ""))
            if m:
                cycle_ids_to_check.add(m.group(1))
            td["events"] = []
            td["provenance"] = db_provenance
            td["_cycle_ref"] = m.group(1) if m else None
            tickets.append(td)
            tids.append(int(td["id"]))

        sim_cycle_layers: set[tuple[str, str]] = set()
        if cycle_ids_to_check and simulated_origins:
            c_ph = ",".join("?" for _ in cycle_ids_to_check)
            c_rows = conn.execute(
                f"""
                SELECT pc.probe_cycle_id, pr.layer, pr.target_url
                FROM probe_cycles pc
                JOIN probe_results pr ON pr.cycle_id = pc.id
                WHERE pc.probe_cycle_id IN ({c_ph})
                """,
                tuple(cycle_ids_to_check),
            ).fetchall()
            for cr in c_rows:
                orig = _url_origin(cr["target_url"])
                if orig and orig in simulated_origins:
                    sim_cycle_layers.add((str(cr["probe_cycle_id"]), str(cr["layer"])))

        for td in tickets:
            cref = td.pop("_cycle_ref", None)
            if cref and (cref, str(td["category"])) in sim_cycle_layers:
                td["provenance"] = "SIMULATED_SERVICE"

        if tids:
            placeholders = ",".join("?" for _ in tids)
            ev_rows = conn.execute(
                f"""
                SELECT * FROM ticket_events
                WHERE ticket_id IN ({placeholders})
                ORDER BY event_time DESC, id DESC
                """,
                tids,
            ).fetchall()
            ev_map: dict[int, list[dict[str, Any]]] = {}
            for er in ev_rows:
                tid = int(er["ticket_id"])
                bucket = ev_map.setdefault(tid, [])
                if len(bucket) < 12:
                    bucket.append(dict(er))
            for td in tickets:
                td["events"] = ev_map.get(int(td["id"]), [])

            notif_rows = conn.execute(
                f"""
                SELECT n.*, t.device_id, t.category, t.severity, t.status AS ticket_status
                FROM notification_outbox n
                LEFT JOIN tickets t ON t.id = n.ticket_id
                WHERE n.ticket_id IN ({placeholders})
                ORDER BY n.updated_at DESC, n.id DESC
                LIMIT ?
                """,
                (*tids, MAX_NOTIFICATIONS),
            ).fetchall()

        notif_counts = {"PENDING": 0, "SENDING": 0, "SENT": 0, "FAILED": 0}
        notifications: list[dict[str, Any]] = []
        for nr in notif_rows:
            nd = dict(nr)
            st = str(nd["delivery_status"])
            if st in notif_counts:
                notif_counts[st] += 1
            notifications.append(nd)

        table_counts = {
            tbl: int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
            for tbl in sorted(required_tables)
        }
        eval_rows = conn.execute(
            "SELECT stream_key, last_evaluated_id, updated_at FROM evaluator_state ORDER BY stream_key"
        ).fetchall()
        evaluator_streams = [
            {
                "stream_key": str(r["stream_key"]),
                "last_evaluated_id": int(r["last_evaluated_id"]),
                "updated_at": float(r["updated_at"]),
                "age_s": round(max(0.0, now - float(r["updated_at"])), 1),
            }
            for r in eval_rows
        ]
    finally:
        conn.close()

    # Format series (chronological order, preserving gaps on invalid/None surface temp).
    sys_series = _downsample(
        [
            {
                "ts": float(r["collected_at"]),
                "device_id": str(r["device_id"]),
                "cpu": float(r["cpu"]),
                "ram": float(r["ram"]),
                "disk": float(r["disk"]),
                "temp": None if r["temp"] is None else float(r["temp"]),
                "delayed": bool(r["is_delayed"]),
            }
            for r in reversed(sys_hist_rows)
        ]
    )
    hw_series = _downsample(
        [
            {
                "ts": float(r["collected_at"]),
                "device_id": str(r["device_id"]),
                "target_device_id": str(r["target_device_id"]),
                "surface": float(r["surface"]) if (r["sensor_ok"] == 1 and r["surface"] is not None) else None,
                "sensor_ok": bool(r["sensor_ok"]),
                "raw_status": str(r["raw_status"]),
                "delayed": bool(r["is_delayed"]),
            }
            for r in reversed(hw_hist_rows)
        ]
    )
    probe_by_cycle: dict[str, dict[str, Any]] = {}
    for r in reversed(probe_hist_rows):
        cid = str(r["probe_cycle_id"])
        entry = probe_by_cycle.setdefault(cid, {"ts": float(r["collected_at"]), "cycle_id": cid})
        layer = str(r["layer"])
        entry[layer] = float(r["latency_ms"]) if (r["status"] == "ok" and r["latency_ms"] is not None) else None
        entry[f"{layer}_status"] = str(r["status"])
    probe_series = _downsample(list(probe_by_cycle.values()))

    # Format latest summaries with independent freshness per metric.
    sys_fresh = _eval_row_freshness(latest_sys, now, eval_cfg)
    sys_summary: dict[str, Any] | None = None
    if latest_sys is not None:
        sys_summary = {
            **latest_sys,
            "freshness": sys_fresh,
            "metrics": {
                "cpu": _metric_state(latest_sys.get("cpu"), sys_fresh),
                "ram": _metric_state(latest_sys.get("ram"), sys_fresh),
                "disk": _metric_state(latest_sys.get("disk"), sys_fresh),
                "temp": _metric_state(latest_sys.get("temp"), sys_fresh),
            },
        }
    else:
        empty_m = {"state": "NO_DATA", "reason": "no_data", "row_freshness": "NO_DATA"}
        sys_summary = None

    hw_fresh = _eval_row_freshness(latest_hw, now, eval_cfg)
    hw_summary: dict[str, Any] | None = None
    if latest_hw is not None:
        sensor_ok = bool(latest_hw.get("sensor_ok"))
        unavail_reason = None if (sensor_ok and latest_hw.get("surface") is not None) else f"sensor:{latest_hw.get('raw_status')}"
        hw_summary = {
            **latest_hw,
            "sensor_ok": sensor_ok,
            "freshness": hw_fresh,
            "metric": _metric_state(latest_hw.get("surface"), hw_fresh, extra_unavailable_reason=unavail_reason),
        }

    api_health = _check_api_health(api_url)
    close_gate = _evaluate_close_gate(
        db_path=db_path,
        db_provenance=db_provenance,
        api_db_path=api_db_path,
        api_health=api_health,
    )

    predictions = _collect_predictions(
        db_path=db_path,
        selected_device=selected_device,
        now_ts=now,
        eval_cfg=eval_cfg,
        db_provenance=db_provenance,
    )

    return {
        "generated_at": now,
        "generated_at_iso": datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "device": {
            "selected": selected_device,
            "known": device_known,
            "available": known_targets,
            "linked_sensors": linked_sensor_ids,
        },
        "provenance": {
            "configured_mode": data_mode,
            "db_provenance": db_provenance,
            "reason": db_provenance_reason,
            "simulated_probe_origins": sorted(simulated_origins),
            "note": (
                "Provenance is separate from freshness and is never guessed from device IDs. "
                "Probe URLs matching configured simulated origins (default demo_target.py port 8080) "
                "are explicitly marked SIMULATED_SERVICE."
            ),
        },
        "freshness_rules": {
            "max_sample_age_s": eval_cfg.max_sample_age_s,
            "heartbeat_timeout_s": eval_cfg.heartbeat_timeout_s,
            "max_future_skew_s": eval_cfg.max_future_skew_s,
            "source": "evaluator.EvalConfig / evaluator.is_sample_fresh",
        },
        "close_gate": close_gate,
        "window": {
            "requested": window_key,
            "effective": effective_window,
        },
        "health": {
            "database": {
                "ok": True,
                "path": str(db_path.resolve()),
                "journal_mode": journal_mode,
                "read_only": True,
                "table_counts": table_counts,
            },
            "api": api_health,
            "evaluator_streams": evaluator_streams,
            "probe_cycle": cycle_summary,
            "probe_layers": probe_layers,
        },
        "latest_system": sys_summary,
        "latest_hardware": hw_summary,
        "devices": devices_rows,
        "series": {
            "system": sys_series,
            "hardware": hw_series,
            "probes": probe_series,
        },
        "tickets": {
            "counts": ticket_counts,
            "items": tickets,
        },
        "notifications": {
            "counts": notif_counts,
            "items": notifications,
        },
        "predictions": predictions,
    }


DASHBOARD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="{{ csrf_token }}">
<title>AIOps Lab — Live Dashboard</title>
<style>
  :root {
    --bg: #0f1419; --panel: #171e26; --panel-alt: #1d2630; --border: #2a3644;
    --text: #e6edf3; --muted: #93a1b1; --accent: #4aa3ff;
    --ok: #2ecc71; --warn: #f1c40f; --bad: #e74c3c; --sim: #c084fc;
    --ram: #38bdf8; --disk: #a78bfa; --surf: #fb923c;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; padding: 14px 20px; border-bottom: 1px solid var(--border);
    background: #121820; position: sticky; top: 0; z-index: 10;
  }
  .title-wrap { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  h1 { margin: 0; font-size: 18px; font-weight: 650; }
  h2 { margin: 0 0 10px 0; font-size: 13.5px; font-weight: 650; text-transform: uppercase; letter-spacing: 0.04em; }
  .controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 12px; color: var(--muted); }
  select, button, input[type="password"] {
    background: var(--panel-alt); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 5px 9px; font: inherit;
  }
  button { cursor: pointer; }
  button:hover { border-color: var(--accent); }
  button.primary { background: #1d4ed8; border-color: #2563eb; color: #fff; font-weight: 600; }
  button.primary:disabled { opacity: 0.45; cursor: not-allowed; }
  main { padding: 16px 20px 40px; max-width: 1440px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
  .banner {
    padding: 10px 14px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--panel); font-size: 12.5px; color: var(--muted);
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px;
  }
  .banner.sim { border-color: rgba(192,132,252,0.55); background: rgba(192,132,252,0.08); color: #e9d5ff; }
  .banner.warn { border-color: rgba(241,196,15,0.55); background: rgba(241,196,15,0.08); color: #fef08a; }
  .banner.err { border-color: rgba(231,76,60,0.65); background: rgba(231,76,60,0.12); color: #fecaca; }
  .badge {
    display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px;
    font-weight: 650; letter-spacing: 0.03em; border: 1px solid transparent; white-space: nowrap;
  }
  .b-ok { background: rgba(46,204,113,0.15); color: #6ee7b7; border-color: rgba(46,204,113,0.4); }
  .b-warn { background: rgba(241,196,15,0.15); color: #fde68a; border-color: rgba(241,196,15,0.4); }
  .b-bad { background: rgba(231,76,60,0.18); color: #fca5a5; border-color: rgba(231,76,60,0.45); }
  .b-sim { background: rgba(192,132,252,0.18); color: #e9d5ff; border-color: rgba(192,132,252,0.45); }
  .b-muted { background: rgba(147,161,177,0.14); color: #cbd5e1; border-color: rgba(147,161,177,0.3); }
  .b-info { background: rgba(74,163,255,0.16); color: #bae6fd; border-color: rgba(74,163,255,0.4); }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
  .kpi-label { font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; align-items: center; gap: 6px; }
  .kpi-tags { display: flex; gap: 5px; flex-wrap: wrap; margin-top: 5px; }
  .kpi-val { font-size: 26px; font-weight: 700; margin: 6px 0 3px; font-variant-numeric: tabular-nums; }
  .kpi-val.stale { color: #fde68a; }
  .kpi-val.unavail { color: #fca5a5; font-size: 20px; }
  .kpi-sub { font-size: 11.5px; color: var(--muted); }
  .bar-track { height: 6px; background: #26313d; border-radius: 999px; overflow: hidden; margin-top: 8px; }
  .bar-fill { height: 100%; transition: width 0.2s ease; }
  .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 14px; }
  .chart-box { width: 100%; height: 220px; display: block; background: #121820; border: 1px solid #222d39; border-radius: 8px; }
  .legend { display: flex; gap: 14px; flex-wrap: wrap; font-size: 11.5px; color: var(--muted); margin-bottom: 8px; }
  .legend-dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 5px; vertical-align: middle; }
  .probe-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin-top: 10px; }
  .probe-card { background: var(--panel-alt); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 8px 9px; border-bottom: 1px solid #222d3a; vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.03em; }
  .table-wrap { overflow-x: auto; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 11.8px; }
  .ticket-card { background: var(--panel-alt); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; margin-bottom: 10px; }
  .ticket-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }
  .close-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-top: 10px; padding-top: 10px; border-top: 1px solid #2c3847; }
  .close-bar input[type="password"] { min-width: 240px; }
  .ev-list { margin: 8px 0 0; padding-left: 18px; font-size: 11.8px; color: var(--muted); }
  .ev-list li { margin: 2px 0; }
  .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin: 8px 0 10px; }
  .tab { padding: 4px 10px; border-radius: 6px; font-size: 12px; background: var(--panel-alt); border: 1px solid var(--border); color: var(--muted); cursor: pointer; }
  .tab.active { color: var(--text); border-color: var(--accent); background: rgba(74,163,255,0.14); }
  .status-msg { font-size: 12px; margin-top: 6px; }
  details summary { cursor: pointer; font-size: 12px; color: var(--accent); margin-top: 6px; }
  .muted { color: var(--muted); }
  .empty { color: var(--muted); font-size: 12.5px; padding: 10px 0; }
  @media (max-width: 600px) { .two-col { grid-template-columns: 1fr; } }
  .pred-panel { background: var(--panel-alt); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; margin: 14px 0; }
  .pred-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 8px; margin-bottom: 6px; }
  .pred-title { font-size: 13.5px; font-weight: 600; color: var(--text); margin: 0; }
  .pred-meta { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; font-size: 11.5px; color: var(--muted); margin-bottom: 8px; }
  .pred-pill { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; border: 1px solid var(--border); }
  .pred-pill-warn { color: #fecaca; border-color: #ef4444; background: rgba(239,68,68,0.16); }
  .pred-pill-exceeded { color: #fee2e2; border-color: #dc2626; background: rgba(220,38,38,0.28); }
  .pred-pill-horizon { color: #bfdbfe; border-color: var(--accent); background: rgba(74,163,255,0.12); }
  .pred-pill-stale { color: #fde68a; border-color: #d97706; background: rgba(217,119,6,0.16); }
  .pred-pill-insuff { color: #cbd5e1; border-color: #64748b; background: rgba(100,116,139,0.16); }
  .pred-pill-neutral { color: var(--muted); border-color: var(--border); background: transparent; }
  .pred-thr-unverified { color: #fde68a; border-color: #d97706; background: rgba(217,119,6,0.16); }
  .pred-thr-verified { color: #86efac; border-color: #16a34a; background: rgba(22,163,74,0.14); }
  .pred-eta-action { color: #fecaca; font-weight: 600; }
  .pred-eta-horizon { color: #bfdbfe; }
  .pred-eta-none { color: var(--muted); }
  .pred-note { font-size: 11.2px; color: var(--muted); margin: 6px 0 0; }
  .pred-err { color: #fca5a5; font-size: 12px; padding: 6px 0; }
  .pred-hidden { display: none; }
</style>
</head>
<body>
<header>
  <div class="title-wrap">
    <h1>AIOps Lab Dashboard</h1>
    <span id="prov-badge" class="badge b-muted">LOADING</span>
    <span id="dev-badge" class="badge b-info mono">device: —</span>
    <span id="ro-badge" class="badge b-muted">READ-ONLY DB</span>
  </div>
  <div class="controls">
    <label>Device:
      <select id="device-select"></select>
    </label>
    <label>Window:
      <select id="window-select">
        <option value="auto" selected>Auto</option>
        <option value="15m">15m</option>
        <option value="1h">1h</option>
        <option value="6h">6h</option>
        <option value="24h">24h</option>
        <option value="all">All</option>
      </select>
    </label>
    <button id="toggle-refresh">Pause</button>
    <button id="refresh-now">Refresh</button>
    <span id="last-updated" class="mono">waiting...</span>
  </div>
</header>

<main>
  <div id="error-banner" class="banner err" style="display:none;"></div>
  <div id="prov-banner" class="banner"></div>

  <section class="kpi-grid" id="kpi-grid"></section>
  <section id="prediction-panel" class="pred-panel" aria-label="Predictive monitoring baseline">
    <div class="pred-head">
      <h2 class="pred-title">Predictive Monitoring — OLS linear trend (preliminary predictive baseline)</h2>
      <span id="pred-device-meta" class="mono muted">device: —</span>
    </div>
    <div id="pred-meta" class="pred-meta"></div>
    <div id="pred-error" class="pred-err pred-hidden"></div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Metric</th>
            <th>Current Value</th>
            <th>Threshold</th>
            <th>Trend</th>
            <th>Est. Time to Threshold</th>
            <th>Prediction Status</th>
          </tr>
        </thead>
        <tbody id="pred-tbody">
          <tr><td colspan="6" class="empty">Waiting for prediction baseline…</td></tr>
        </tbody>
      </table>
    </div>
    <p id="pred-note" class="pred-note">Preliminary predictive baseline only; accuracy is not validated. Read-only; does not create tickets or notifications.</p>
  </section>

  <section class="two-col">
    <div class="card">
      <h2 id="res-chart-title">Historical Resource Utilization (%)</h2>
      <div class="legend">
        <span><i class="legend-dot" style="background:var(--accent)"></i>CPU</span>
        <span><i class="legend-dot" style="background:var(--ram)"></i>RAM</span>
        <span><i class="legend-dot" style="background:var(--disk)"></i>Disk</span>
        <span id="sys-chart-meta" class="mono"></span>
      </div>
      <div id="chart-resources"></div>
    </div>
    <div class="card">
      <h2 id="temp-chart-title">Temperature History (°C)</h2>
      <div class="legend">
        <span><i class="legend-dot" style="background:var(--bad)"></i>CPU Temp</span>
        <span><i class="legend-dot" style="background:var(--surf)"></i>Linked ESP32 Surface Temp</span>
        <span id="temp-chart-meta" class="mono"></span>
      </div>
      <div id="chart-temps"></div>
    </div>
  </section>

  <section class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
      <h2>Web / API / Database & Service Health</h2>
      <div id="service-pills" style="display:flex;gap:8px;flex-wrap:wrap;"></div>
    </div>
    <div id="probe-meta" class="muted" style="font-size:12px;margin-top:4px;"></div>
    <div id="probe-grid" class="probe-grid"></div>
    <div style="margin-top:12px;">
      <div class="legend">
        <span><i class="legend-dot" style="background:#38bdf8"></i>gateway ms</span>
        <span><i class="legend-dot" style="background:#2ecc71"></i>web ms</span>
        <span><i class="legend-dot" style="background:#f1c40f"></i>api ms</span>
        <span><i class="legend-dot" style="background:#c084fc"></i>db ms</span>
      </div>
      <div id="chart-probes"></div>
    </div>
  </section>

  <section class="card">
    <h2>Device Connectivity & Telemetry Freshness</h2>
    <div class="table-wrap" id="devices-wrap"></div>
    <div id="evaluator-wrap" style="margin-top:12px;"></div>
  </section>

  <section class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
      <h2>Tickets (Open / Recovered / Closed)</h2>
      <div id="ticket-counts" style="display:flex;gap:6px;flex-wrap:wrap;"></div>
    </div>
    <div id="close-gate-banner" class="banner" style="margin-top:8px;"></div>
    <div class="tabs" id="ticket-tabs">
      <button class="tab active" data-filter="ALL">All</button>
      <button class="tab" data-filter="OPEN">Open</button>
      <button class="tab" data-filter="RECOVERED">Recovered</button>
      <button class="tab" data-filter="CLOSED">Closed</button>
    </div>
    <div id="tickets-empty" class="empty" style="display:none;"></div>
    <div id="tickets-wrap"></div>
  </section>

  <section class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
      <h2>Notification Delivery Status</h2>
      <div id="notif-counts" style="display:flex;gap:6px;flex-wrap:wrap;"></div>
    </div>
    <div class="table-wrap" id="notifs-wrap"></div>
  </section>
</main>

<script nonce="{{ csp_nonce }}">
(() => {
  const CSRF_TOKEN = document.querySelector('meta[name="csrf-token"]').content;
  const REFRESH_MS = {{ refresh_ms }};
  let paused = false;
  let ticketFilter = "ALL";
  let selectedDevice = "";
  let refreshInFlight = false;
  let refreshQueued = false;
  let refreshSeq = 0;
  let timerId = null;

  // Persistent per-ticket UI state & DOM nodes (never destroyed by auto-refresh).
  const ticketCards = new Map();

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined) continue;
        if (k === "className") node.className = v;
        else if (k === "style") node.setAttribute("style", v);
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
        else node.setAttribute(k, String(v));
      }
    }
    for (const c of children) {
      if (c === null || c === undefined) continue;
      node.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
    }
    return node;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== null && v !== undefined) node.setAttribute(k, String(v));
      }
    }
    return node;
  }

  function fmtTime(ts) {
    if (ts === null || ts === undefined) return "—";
    return new Date(ts * 1000).toLocaleString(undefined, {
      month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false
    });
  }

  function fmtAge(age) {
    if (age === null || age === undefined) return "—";
    if (age < 60) return `${age.toFixed(1)}s ago`;
    if (age < 3600) return `${(age / 60).toFixed(1)}m ago`;
    if (age < 86400) return `${(age / 3600).toFixed(1)}h ago`;
    return `${(age / 86400).toFixed(1)}d ago`;
  }

  function badgeClass(label) {
    const s = String(label || "").toUpperCase();
    if (["FRESH", "OK", "SENT", "CLOSED", "LIVE"].includes(s)) return "b-ok";
    if (["STALE", "RECOVERED", "PENDING", "SENDING", "REPLAY", "UNKNOWN", "DELAYED"].includes(s)) return "b-warn";
    if (["UNAVAILABLE", "FAIL", "FAILED", "OPEN", "CRITICAL", "HIGH", "ERROR"].includes(s)) return "b-bad";
    if (["SIMULATED", "SIMULATED_SERVICE", "EXPERIMENTAL"].includes(s)) return "b-sim";
    return "b-muted";
  }

  function badge(label, text) {
    const s = String(label || "UNKNOWN").toUpperCase();
    return el("span", { className: `badge ${badgeClass(s)}` }, text || s);
  }

  function renderLineChart(container, seriesList, opts) {
    container.replaceChildren();
    const allPts = [];
    for (const s of seriesList) {
      for (const p of s.data) {
        if (p.v !== null && p.v !== undefined && Number.isFinite(p.v)) allPts.push(p);
      }
    }
    if (!allPts.length) {
      container.appendChild(el("div", { className: "empty" }, "No data points for selected device and window."));
      return;
    }
    const W = 640, H = 210, padL = 44, padR = 14, padT = 14, padB = 26;
    const minT = Math.min(...allPts.map(p => p.t));
    const maxT = Math.max(...allPts.map(p => p.t));
    const tSpan = Math.max(1, maxT - minT);
    let minY = opts.minY !== undefined ? opts.minY : Math.min(...allPts.map(p => p.v));
    let maxY = opts.maxY !== undefined ? opts.maxY : Math.max(...allPts.map(p => p.v));
    if (opts.minY === undefined) minY = Math.floor(minY - Math.max(1, (maxY - minY) * 0.1));
    if (opts.maxY === undefined) maxY = Math.ceil(maxY + Math.max(1, (maxY - minY) * 0.15));
    const ySpan = Math.max(1, maxY - minY);
    const xOf = (t) => padL + ((t - minT) / tSpan) * (W - padL - padR);
    const yOf = (v) => padT + (1 - (v - minY) / ySpan) * (H - padT - padB);

    const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart-box", preserveAspectRatio: "none" });
    for (let i = 0; i <= 4; i++) {
      const val = minY + (ySpan * i) / 4;
      const y = yOf(val);
      svg.appendChild(svgEl("line", { x1: padL, x2: W - padR, y1: y, y2: y, stroke: "#222f3d", "stroke-width": 1 }));
      const lbl = svgEl("text", { x: padL - 6, y: y + 4, fill: "#8b98a5", "font-size": 10, "text-anchor": "end" });
      lbl.textContent = `${val.toFixed(0)}${opts.unit || ""}`;
      svg.appendChild(lbl);
    }
    const tStart = svgEl("text", { x: padL, y: H - 7, fill: "#8b98a5", "font-size": 10, "text-anchor": "start" });
    tStart.textContent = fmtTime(minT);
    const tEnd = svgEl("text", { x: W - padR, y: H - 7, fill: "#8b98a5", "font-size": 10, "text-anchor": "end" });
    tEnd.textContent = fmtTime(maxT);
    svg.appendChild(tStart);
    svg.appendChild(tEnd);

    for (const s of seriesList) {
      let seg = [];
      const flushSeg = () => {
        if (seg.length === 1) {
          const dot = svgEl("circle", { cx: xOf(seg[0].t), cy: yOf(seg[0].v), r: 3, fill: s.color });
          const title = svgEl("title");
          title.textContent = `${s.name}: ${seg[0].v.toFixed(2)}${opts.unit || ""} @ ${fmtTime(seg[0].t)}`;
          dot.appendChild(title);
          svg.appendChild(dot);
        } else if (seg.length > 1) {
          const d = seg.map((p, idx) => `${idx === 0 ? "M" : "L"}${xOf(p.t).toFixed(1)},${yOf(p.v).toFixed(1)}`).join(" ");
          svg.appendChild(svgEl("path", { d, fill: "none", stroke: s.color, "stroke-width": 2, "stroke-linejoin": "round" }));
          const last = seg[seg.length - 1];
          const dot = svgEl("circle", { cx: xOf(last.t), cy: yOf(last.v), r: 2.6, fill: s.color });
          const title = svgEl("title");
          title.textContent = `${s.name} latest: ${last.v.toFixed(2)}${opts.unit || ""} @ ${fmtTime(last.t)}`;
          dot.appendChild(title);
          svg.appendChild(dot);
        }
        seg = [];
      };
      for (const p of s.data) {
        if (p.v === null || p.v === undefined || !Number.isFinite(p.v)) flushSeg();
        else seg.push(p);
      }
      flushSeg();
    }
    container.appendChild(svg);
  }

  function makeKpi(label, freshState, provLabel, valueText, subText, pct) {
    const valCls = freshState === "STALE" ? "kpi-val mono stale" : (freshState === "UNAVAILABLE" ? "kpi-val mono unavail" : "kpi-val mono");
    const card = el("div", { className: "card" },
      el("div", { className: "kpi-label" }, el("span", null, label), badge(freshState)),
      el("div", { className: "kpi-tags" }, badge(provLabel)),
      el("div", { className: valCls }, valueText),
      el("div", { className: "kpi-sub" }, subText)
    );
    if (pct !== null && pct !== undefined && Number.isFinite(pct) && freshState !== "NO_DATA") {
      const clamped = Math.max(0, Math.min(100, pct));
      // Never render healthy green/blue bar on stale readings.
      const color = freshState === "FRESH"
        ? (clamped >= 90 ? "var(--bad)" : (clamped >= 75 ? "var(--warn)" : "var(--accent)"))
        : "#64748b";
      card.appendChild(el("div", { className: "bar-track" },
        el("div", { className: "bar-fill", style: `width:${clamped.toFixed(1)}%;background:${color};` })
      ));
    }
    return card;
  }

  function syncDeviceSelect(available, selected) {
    const sel = document.getElementById("device-select");
    const list = [...available];
    if (selected && !list.includes(selected)) list.push(selected);
    const existing = Array.from(sel.options).map(o => o.value);
    const same = existing.length === list.length && existing.every((v, i) => v === list[i]);
    if (!same) {
      sel.replaceChildren();
      if (!list.length) {
        sel.appendChild(el("option", { value: "" }, "(no devices)"));
      } else {
        for (const d of list) {
          sel.appendChild(el("option", { value: d }, available.includes(d) ? d : `${d} (no data)`));
        }
      }
    }
    if (selected) sel.value = selected;
    selectedDevice = sel.value;
  }

  function ensureTicketCard(t, closeGate) {
    let entry = ticketCards.get(t.id);
    if (entry) return entry;

    const idSpan = el("strong", { className: "mono" }, `#${t.id}`);
    const statusB = el("span", { className: "badge" });
    const sevB = el("span", { className: "badge" });
    const provB = el("span", { className: "badge" });
    const metaSpan = el("span", { className: "mono" });
    const ownerSpan = el("span", { className: "muted" });
    const countsSpan = el("div", { className: "mono muted" });
    const evTextDiv = el("div", { className: "mono", style: "margin-top:6px;font-size:12px;word-break:break-word;" });
    const tsDiv = el("div", { className: "muted", style: "margin-top:4px;font-size:11.5px;" });

    const tokenInput = el("input", {
      type: "password",
      placeholder: "Operator tickets:close X-Token",
      autocomplete: "off",
      spellcheck: "false"
    });
    const closeBtn = el("button", { className: "primary" }, `Close Ticket #${t.id}`);
    const closeHint = el("span", { className: "muted", style: "font-size:12px;" });
    const closeBar = el("div", { className: "close-bar", style: "display:none;" },
      closeHint, tokenInput, closeBtn
    );
    const statusMsg = el("div", { className: "status-msg", style: "display:none;" });

    const detailsEl = el("details", null);
    const summaryEl = el("summary", null);
    const evListEl = el("ul", { className: "ev-list" });
    detailsEl.appendChild(summaryEl);
    detailsEl.appendChild(evListEl);

    const card = el("div", { className: "ticket-card" },
      el("div", { className: "ticket-head" },
        el("div", { style: "display:flex;align-items:center;gap:7px;flex-wrap:wrap;" },
          idSpan, statusB, sevB, provB, metaSpan, ownerSpan
        ),
        countsSpan
      ),
      evTextDiv, tsDiv, closeBar, statusMsg, detailsEl
    );

    entry = {
      id: t.id,
      card, statusB, sevB, provB, metaSpan, ownerSpan, countsSpan,
      evTextDiv, tsDiv, closeBar, closeHint, tokenInput, closeBtn, statusMsg,
      detailsEl, summaryEl, evListEl,
      detailsOpen: false,
      closing: false,
      latestGateEnabled: Boolean(closeGate.enabled),
      latestGateDetail: closeGate.detail || closeGate.reason,
      currentDeviceVisible: true,
      currentStatus: t.status,
    };

    detailsEl.addEventListener("toggle", () => {
      entry.detailsOpen = detailsEl.open;
    });

    closeBtn.addEventListener("click", async () => {
      if (entry.closing) return;
      if (!entry.latestGateEnabled) {
        statusMsg.style.display = "block";
        statusMsg.style.color = "#fde68a";
        statusMsg.textContent = `Closure disabled: ${entry.latestGateDetail}`;
        return;
      }
      const tok = tokenInput.value.trim();
      if (!tok) {
        statusMsg.style.display = "block";
        statusMsg.style.color = "#fde68a";
        statusMsg.textContent = "Enter an operator tickets:close X-Token first.";
        return;
      }
      entry.closing = true;
      closeBtn.disabled = true;
      tokenInput.value = "";
      statusMsg.style.display = "block";
      statusMsg.style.color = "var(--muted)";
      statusMsg.textContent = "Submitting closure via loopback ingest API...";
      try {
        const resp = await fetch(`/api/tickets/${entry.id}/close`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Token": tok,
            "X-CSRF-Token": CSRF_TOKEN
          },
          body: "{}"
        });
        const data = await resp.json().catch(() => ({}));
        if (resp.ok && data.ok) {
          statusMsg.style.color = "#6ee7b7";
          statusMsg.textContent = `Closed ticket #${entry.id}.`;
          entry.closing = false;
          setTimeout(() => loadSnapshot(false), 250);
        } else {
          statusMsg.style.color = "#fca5a5";
          statusMsg.textContent = `Denied (${resp.status}): ${data.detail || data.error || "close failed"}`;
        }
      } catch (err) {
        statusMsg.style.color = "#fca5a5";
        statusMsg.textContent = `Request failed: ${err}`;
      } finally {
        entry.closing = false;
        closeBtn.disabled = !entry.latestGateEnabled;
      }
    });

    ticketCards.set(t.id, entry);
    document.getElementById("tickets-wrap").appendChild(card);
    return entry;
  }

  function reconcileTickets(items, closeGate) {
    const activeIds = new Set(items.map(t => t.id));
    const wrap = document.getElementById("tickets-wrap");

    for (const [id, entry] of ticketCards.entries()) {
      if (!activeIds.has(id)) {
        entry.currentDeviceVisible = false;
        entry.card.style.display = "none";
      }
    }

    let visibleCount = 0;
    for (const t of items) {
      const entry = ensureTicketCard(t, closeGate);
      entry.currentDeviceVisible = true;
      entry.currentStatus = t.status;
      entry.latestGateEnabled = Boolean(closeGate.enabled);
      entry.latestGateDetail = closeGate.detail || closeGate.reason;

      entry.statusB.className = `badge ${badgeClass(t.status)}`;
      entry.statusB.textContent = t.status;
      entry.sevB.className = `badge ${badgeClass(t.severity)}`;
      entry.sevB.textContent = String(t.severity).toUpperCase();
      entry.provB.className = `badge ${badgeClass(t.provenance)}`;
      entry.provB.textContent = t.provenance;
      entry.metaSpan.textContent = `${t.device_id} · ${t.category}`;
      entry.ownerSpan.textContent = `owner=${t.owner}`;
      entry.countsSpan.textContent = `strikes=${t.strike_count} · recovery=${t.recovery_count} · updated=${fmtTime(t.updated_at)}`;
      entry.evTextDiv.textContent = t.evidence;
      entry.tsDiv.textContent = `created=${fmtTime(t.created_at)} · recovered=${fmtTime(t.recovered_at)} · closed=${fmtTime(t.closed_at)}${t.feedback_label ? " · feedback=" + t.feedback_label : ""}`;

      // Update close bar state WITHOUT clearing password input or closure statusMsg.
      if (t.status === "RECOVERED") {
        entry.closeBar.style.display = "flex";
        entry.closeHint.textContent = closeGate.enabled
          ? "Authenticated closure (verified same live DB):"
          : `Closure disabled (${closeGate.reason}):`;
        entry.closeBtn.disabled = entry.closing || !closeGate.enabled;
        entry.tokenInput.disabled = entry.closing || !closeGate.enabled;
      } else {
        entry.closeBar.style.display = "none";
      }

      // Update events list preserving detailsEl.open.
      const events = t.events || [];
      entry.summaryEl.textContent = `Event history (${events.length})`;
      entry.detailsEl.style.display = events.length ? "" : "none";
      const sig = events.map(e => `${e.id}:${e.event_time}:${e.event_type}`).join("|");
      if (entry.evListEl.dataset.sig !== sig) {
        entry.evListEl.replaceChildren(
          ...events.map(ev => el("li", { className: "mono" },
            `${fmtTime(ev.event_time)} [${ev.event_type}] (${ev.role}) ${ev.evidence}`
          ))
        );
        entry.evListEl.dataset.sig = sig;
      }
      entry.detailsEl.open = entry.detailsOpen;

      const matchesFilter = (ticketFilter === "ALL" || t.status === ticketFilter);
      entry.card.style.display = matchesFilter ? "" : "none";
      if (matchesFilter) visibleCount++;
      wrap.appendChild(entry.card);
    }

    const emptyEl = document.getElementById("tickets-empty");
    if (visibleCount === 0) {
      emptyEl.style.display = "block";
      emptyEl.textContent = items.length === 0
        ? "No tickets for selected device."
        : `No tickets matching filter: ${ticketFilter}.`;
    } else {
      emptyEl.style.display = "none";
    }
  }

  function applyTicketFilterOnly() {
    let visibleCount = 0;
    let totalForDevice = 0;
    for (const entry of ticketCards.values()) {
      if (!entry.currentDeviceVisible) {
        entry.card.style.display = "none";
        continue;
      }
      totalForDevice++;
      const show = ticketFilter === "ALL" || entry.currentStatus === ticketFilter;
      entry.card.style.display = show ? "" : "none";
      if (show) visibleCount++;
    }
    const emptyEl = document.getElementById("tickets-empty");
    if (visibleCount === 0) {
      emptyEl.style.display = "block";
      emptyEl.textContent = totalForDevice === 0
        ? "No tickets for selected device."
        : `No tickets matching filter: ${ticketFilter}.`;
    } else {
      emptyEl.style.display = "none";
    }
  }

  const PRED_METRIC_ORDER = ["cpu", "ram", "disk", "cpu_temp", "surface_temp"];
  const PRED_STALE_SET = new Set(["STALE_DATA", "SENSOR_DISCONNECTED", "INVALID_LATEST_SAMPLE", "NO_DATA"]);

  function fmtPredEta(sec) {
    if (typeof sec !== "number" || !Number.isFinite(sec) || sec <= 0) return "—";
    if (sec < 60) return `${sec.toFixed(1)}s`;
    const mins = Math.floor(sec / 60);
    const rem = Math.round(sec - mins * 60);
    return rem > 0 ? `${mins}m ${rem}s` : `${mins}m`;
  }

  function derivePredTrend(m) {
    if (m.trend === "RISING" || m.trend === "FALLING" || m.trend === "STABLE") return m.trend;
    const s = m.slope, band = m.min_slope_per_s;
    if (typeof s === "number" && Number.isFinite(s) && typeof band === "number" && Number.isFinite(band) && band > 0) {
      if (s >= band) return "RISING";
      if (s <= -band) return "FALLING";
      return "STABLE";
    }
    return "UNKNOWN";
  }

  function predTrendLabel(trend) {
    if (trend === "RISING") return "Rising";
    if (trend === "FALLING") return "Falling";
    if (trend === "STABLE") return "Stable";
    return "—";
  }

  function predStatusInfo(status) {
    if (status === "WARNING") return { cls: "pred-pill pred-pill-warn", text: "WARNING" };
    if (status === "ALREADY_EXCEEDED") return { cls: "pred-pill pred-pill-exceeded", text: "ALREADY EXCEEDED (not predictive)" };
    if (status === "OUT_OF_HORIZON") return { cls: "pred-pill pred-pill-horizon", text: "OUT OF HORIZON" };
    if (PRED_STALE_SET.has(status)) return { cls: "pred-pill pred-pill-stale", text: String(status).replace(/_/g, " ") };
    if (status === "INSUFFICIENT_DATA") return { cls: "pred-pill pred-pill-insuff", text: "INSUFFICIENT DATA" };
    return { cls: "pred-pill pred-pill-neutral", text: String(status || "UNKNOWN").replace(/_/g, " ") };
  }

  function renderPredictionsError(err) {
    const errEl = document.getElementById("pred-error");
    const tbody = document.getElementById("pred-tbody");
    if (errEl) {
      errEl.className = "pred-err";
      errEl.textContent = `Predictive panel unavailable: ${err}`;
    }
    if (tbody) {
      const td = el("td", { className: "empty" }, "Prediction data unavailable; existing monitoring unaffected.");
      td.colSpan = 6;
      tbody.replaceChildren(el("tr", null, td));
    }
  }

  function renderPredictions(snap) {
    const devMeta = document.getElementById("pred-device-meta");
    const metaEl = document.getElementById("pred-meta");
    const errEl = document.getElementById("pred-error");
    const tbody = document.getElementById("pred-tbody");
    const noteEl = document.getElementById("pred-note");
    if (!devMeta || !metaEl || !errEl || !tbody) return;

    const p = snap && snap.predictions;
    const selectedDev = (snap && snap.device && snap.device.selected) || "(none)";
    if (!p || typeof p !== "object" || Array.isArray(p)) {
      devMeta.textContent = `device: ${selectedDev}`;
      metaEl.replaceChildren();
      renderPredictionsError("missing predictions payload");
      return;
    }

    devMeta.textContent = `device: ${p.device_id || selectedDev}`;
    const thr = (p.thresholds && typeof p.thresholds === "object" && !Array.isArray(p.thresholds)) ? p.thresholds : {};
    const verified = thr.runtime_verified === true;
    const thrStatus = String(thr.verification_status || "UNVERIFIED_UNKNOWN");
    const thrBadge = el(
      "span",
      { className: verified ? "pred-pill pred-thr-verified" : "pred-pill pred-thr-unverified" },
      `Thresholds: ${thrStatus}`
    );
    const thrDetail = el(
      "span",
      { className: "mono" },
      `source=${thr.source || "unknown"} explicit=${Boolean(thr.explicitly_supplied)} runtime_verified=${verified}`
    );
    const baselineBadge = el(
      "span",
      { className: "pred-pill pred-pill-neutral" },
      `${p.confidence_status || "UNVALIDATED_PRELIMINARY_HEURISTIC"}`
    );
    const dsSpan = el("span", { className: "mono" }, `dataset=${p.dataset_kind || "UNKNOWN"}`);
    metaEl.replaceChildren(baselineBadge, thrBadge, thrDetail, dsSpan);

    if (noteEl) {
      const warnTxt = (!verified && thr.warning) ? ` ${thr.warning}` : "";
      noteEl.textContent = `${p.model_label || "OLS linear trend (preliminary predictive baseline)"} — predictive accuracy not validated; read-only (no automatic tickets).${warnTxt}`;
    }

    if (p.available !== true) {
      errEl.className = "pred-err";
      errEl.textContent = `Predictions unavailable: ${p.error || "unknown_error"} (existing monitoring, ticketing, and notifications unaffected).`;
      const td = el("td", { className: "empty" }, "No predictive forecasts available for current view.");
      td.colSpan = 6;
      tbody.replaceChildren(el("tr", null, td));
      return;
    }

    errEl.className = "pred-err pred-hidden";
    errEl.textContent = "";

    const metrics = (p.metrics && typeof p.metrics === "object" && !Array.isArray(p.metrics)) ? p.metrics : {};
    const keys = PRED_METRIC_ORDER.filter(k => Object.prototype.hasOwnProperty.call(metrics, k));
    for (const k of Object.keys(metrics)) {
      if (!keys.includes(k)) keys.push(k);
    }

    if (keys.length === 0) {
      const td = el("td", { className: "empty" }, "No metrics returned by predictor.");
      td.colSpan = 6;
      tbody.replaceChildren(el("tr", null, td));
      return;
    }

    const rows = [];
    for (const mid of keys) {
      const m = metrics[mid];
      if (!m || typeof m !== "object" || Array.isArray(m)) continue;
      const unit = m.unit ? ` ${m.unit}` : "";
      const valTxt = (typeof m.latest_value === "number" && Number.isFinite(m.latest_value))
        ? `${m.latest_value.toFixed(1)}${unit}`
        : "—";
      const thrTxt = (typeof m.threshold === "number" && Number.isFinite(m.threshold))
        ? `${m.threshold.toFixed(1)}${unit}`
        : "—";
      const trendTxt = predTrendLabel(derivePredTrend(m));
      const status = String(m.status || "NO_DATA");
      const info = predStatusInfo(status);

      let etaNode;
      if (status === "WARNING" && typeof m.display_eta_s === "number" && Number.isFinite(m.display_eta_s)) {
        etaNode = el("span", { className: "pred-eta-action mono" }, fmtPredEta(m.display_eta_s));
      } else if (status === "WARNING" && typeof m.eta_s === "number" && Number.isFinite(m.eta_s) && m.eta_s > 0) {
        etaNode = el("span", { className: "pred-eta-action mono" }, fmtPredEta(m.eta_s));
      } else if (status === "OUT_OF_HORIZON") {
        const rawEta = (typeof m.display_eta_s === "number" && Number.isFinite(m.display_eta_s))
          ? m.display_eta_s
          : m.eta_s;
        const hz = m.heuristic_gates && m.heuristic_gates.warning_horizon_s;
        const hzTxt = (typeof hz === "number" && Number.isFinite(hz)) ? `${hz}s` : "configured";
        etaNode = (typeof rawEta === "number" && Number.isFinite(rawEta) && rawEta > 0)
          ? el("span", { className: "pred-eta-horizon mono" }, `${fmtPredEta(rawEta)} (outside ${hzTxt} warning horizon)`)
          : el("span", { className: "pred-eta-none" }, "—");
      } else {
        etaNode = el("span", { className: "pred-eta-none" }, "—");
      }

      const reasonSpan = m.suppression_reason
        ? el("span", { className: "muted mono" }, ` (${m.suppression_reason})`)
        : null;
      const statusCell = reasonSpan
        ? el("td", null, el("span", { className: info.cls }, info.text), reasonSpan)
        : el("td", null, el("span", { className: info.cls }, info.text));

      rows.push(
        el("tr", null,
          el("td", null, m.label || mid),
          el("td", { className: "mono" }, valTxt),
          el("td", { className: "mono" }, thrTxt),
          el("td", null, trendTxt),
          el("td", null, etaNode),
          statusCell
        )
      );
    }
    tbody.replaceChildren(...rows);
  }

  function renderSnapshot(snap) {
    const dev = snap.device.selected || "(none)";
    syncDeviceSelect(snap.device.available || [], snap.device.selected || "");
    document.getElementById("last-updated").textContent = `updated ${fmtTime(snap.generated_at)} (${snap.window.effective})`;

    const provBadge = document.getElementById("prov-badge");
    provBadge.className = `badge ${badgeClass(snap.provenance.db_provenance)}`;
    provBadge.textContent = `DB: ${snap.provenance.db_provenance}`;
    document.getElementById("dev-badge").textContent = `device: ${dev}`;

    const provBanner = document.getElementById("prov-banner");
    const pbCls = ["SIMULATED", "EXPERIMENTAL"].includes(snap.provenance.db_provenance) ? "banner sim"
      : (["REPLAY", "UNKNOWN"].includes(snap.provenance.db_provenance) ? "banner warn" : "banner");
    provBanner.className = pbCls;
    provBanner.replaceChildren(
      el("div", null,
        el("strong", null, `DB Provenance: ${snap.provenance.db_provenance}`),
        ` — ${snap.provenance.reason}. `,
        el("span", { className: "muted" },
          `Freshness rules: max_age=${snap.freshness_rules.max_sample_age_s}s, heartbeat=${snap.freshness_rules.heartbeat_timeout_s}s (${snap.freshness_rules.source}). ${snap.provenance.note}`
        )
      ),
      el("span", { className: "mono muted" }, `linked sensors: ${(snap.device.linked_sensors || []).join(", ") || "none"}`)
    );

    // KPI Cards (every metric has its OWN freshness badge + separate DB provenance badge).
    const kpiGrid = document.getElementById("kpi-grid");
    kpiGrid.replaceChildren();
    const s = snap.latest_system;
    const h = snap.latest_hardware;
    const prov = snap.provenance.db_provenance;
    if (s) {
      const fTxt = `${fmtAge(s.freshness.receipt_age_s)} · est_age=${s.freshness.estimated_age_s ?? "—"}s · ${s.freshness.reason}${s.freshness.heartbeat_expired ? " · heartbeat_expired" : ""}`;
      const cpuM = s.metrics.cpu, ramM = s.metrics.ram, diskM = s.metrics.disk, tempM = s.metrics.temp;
      kpiGrid.appendChild(makeKpi("CPU Utilization", cpuM.state, prov, `${s.cpu.toFixed(1)}%`, `${s.device_id} · ${s.device_profile} · ${fTxt}`, s.cpu));
      kpiGrid.appendChild(makeKpi("RAM Utilization", ramM.state, prov, `${s.ram.toFixed(1)}%`, `${s.device_id} · ${fmtTime(s.collected_at)} · ${fTxt}`, s.ram));
      kpiGrid.appendChild(makeKpi("Disk Utilization", diskM.state, prov, `${s.disk.toFixed(1)}%`, `path=${s.disk_path} · ${fTxt}`, s.disk));
      const cpuTempTxt = tempM.state === "UNAVAILABLE" ? "UNAVAILABLE" : `${s.temp.toFixed(1)} °C`;
      kpiGrid.appendChild(makeKpi("CPU Temp", tempM.state, prov, cpuTempTxt, `${s.device_id} · ${tempM.reason} · ${fmtAge(s.freshness.receipt_age_s)}`, null));
    } else {
      kpiGrid.appendChild(makeKpi("CPU / RAM / Disk / Temp", "NO_DATA", prov, "NO DATA", `No telemetry rows for device ${dev}`, null));
    }
    if (h) {
      const hm = h.metric;
      const valTxt = hm.state === "UNAVAILABLE" ? "UNAVAILABLE" : `${h.surface.toFixed(2)} °C`;
      const extra = [];
      if (h.voltage !== null && h.voltage !== undefined) extra.push(`${h.voltage.toFixed(2)}V`);
      if (h.current !== null && h.current !== undefined) extra.push(`${h.current.toFixed(2)}A`);
      const sub = `${h.device_id} → ${h.target_device_id} · raw_status=${h.raw_status} · ${hm.reason} · ${fmtAge(h.freshness.receipt_age_s)}${extra.length ? " · " + extra.join(" ") : ""}`;
      kpiGrid.appendChild(makeKpi("ESP32 Surface Temp", hm.state, prov, valTxt, sub, null));
    } else {
      kpiGrid.appendChild(makeKpi("ESP32 Surface Temp", "NO_DATA", prov, "NO DATA", `No hardware_telemetry targeting ${dev}`, null));
    }

    // Predictive monitoring baseline (isolated so errors never affect existing UI).
    try {
      renderPredictions(snap);
    } catch (err) {
      renderPredictionsError(err);
    }

    // Charts scoped to selected device.
    document.getElementById("res-chart-title").textContent = `Historical Resource Utilization (%) — ${dev}`;
    document.getElementById("temp-chart-title").textContent = `Temperature History (°C) — ${dev}`;
    const sysData = snap.series.system || [];
    const hwData = snap.series.hardware || [];
    document.getElementById("sys-chart-meta").textContent = `${sysData.length} pts`;
    document.getElementById("temp-chart-meta").textContent = `cpu=${sysData.length} hw=${hwData.length}`;
    renderLineChart(document.getElementById("chart-resources"), [
      { name: "CPU", color: "#4aa3ff", data: sysData.map(p => ({ t: p.ts, v: p.cpu })) },
      { name: "RAM", color: "#38bdf8", data: sysData.map(p => ({ t: p.ts, v: p.ram })) },
      { name: "Disk", color: "#a78bfa", data: sysData.map(p => ({ t: p.ts, v: p.disk })) },
    ], { minY: 0, maxY: 100, unit: "%" });
    renderLineChart(document.getElementById("chart-temps"), [
      { name: "CPU Temp", color: "#e74c3c", data: sysData.map(p => ({ t: p.ts, v: p.temp })) },
      { name: "ESP32 Surface", color: "#fb923c", data: hwData.map(p => ({ t: p.ts, v: p.surface })) },
    ], { unit: "°C" });

    // Service health pills + probe cards.
    document.getElementById("service-pills").replaceChildren(
      el("span", { className: "badge b-ok" }, `SQLite DB: OK (${snap.health.database.journal_mode}, RO)`),
      el("span", { className: `badge ${snap.health.api.reachable ? "b-ok" : "b-bad"}` },
        snap.health.api.reachable
          ? `Ingest API: UP (${snap.health.api.latency_ms}ms)`
          : `Ingest API: UNAVAILABLE (${snap.health.api.error || snap.health.api.status_code})`
      )
    );
    const pc = snap.health.probe_cycle;
    document.getElementById("probe-meta").textContent = pc
      ? `Latest cycle for ${dev}: ${pc.probe_cycle_id} · ${fmtTime(pc.collected_at)} (${fmtAge(pc.freshness.receipt_age_s)}) · freshness=${pc.freshness.state} (${pc.freshness.reason})`
      : `No probe cycles recorded for ${dev}.`;

    const probeGrid = document.getElementById("probe-grid");
    probeGrid.replaceChildren();
    for (const pl of snap.health.probe_layers) {
      const topBadges = el("div", { style: "display:flex;gap:5px;align-items:center;flex-wrap:wrap;" }, badge(pl.freshness));
      if (pl.freshness === "FRESH" && pl.recorded_status) {
        topBadges.appendChild(badge(pl.recorded_status));
      }
      const statusLine = pl.freshness === "NO_DATA"
        ? "No probe data"
        : (pl.freshness === "FRESH"
          ? `Current status: ${pl.recorded_status}`
          : (pl.recorded_status
            ? `Last recorded: ${pl.recorded_status} (${pl.freshness.toLowerCase()} — not current)`
            : `Unavailable: ${pl.freshness_reason}`));
      const details = [];
      if (pl.http_status !== null && pl.http_status !== undefined) details.push(`HTTP ${pl.http_status}`);
      if (pl.latency_ms !== null && pl.latency_ms !== undefined) details.push(`${pl.latency_ms.toFixed(1)} ms`);
      if (pl.skip_reason) details.push(`skip=${pl.skip_reason}`);
      if (pl.error_detail) details.push(pl.error_detail);
      probeGrid.appendChild(el("div", { className: "probe-card" },
        el("div", { style: "display:flex;justify-content:space-between;align-items:center;gap:6px;" },
          el("strong", null, pl.layer.toUpperCase()),
          topBadges
        ),
        el("div", { className: "kpi-tags" }, badge(pl.service_provenance)),
        el("div", { className: "muted", style: "margin-top:6px;font-size:11.8px;" }, statusLine),
        details.length ? el("div", { className: "muted mono", style: "margin-top:2px;font-size:11.3px;" }, details.join(" · ")) : null,
        pl.target_url ? el("div", { className: "muted mono", style: "margin-top:2px;font-size:11px;word-break:break-all;" }, pl.target_url) : null
      ));
    }

    const prSeries = snap.series.probes || [];
    renderLineChart(document.getElementById("chart-probes"), [
      { name: "gateway", color: "#38bdf8", data: prSeries.map(p => ({ t: p.ts, v: p.gateway ?? null })) },
      { name: "web", color: "#2ecc71", data: prSeries.map(p => ({ t: p.ts, v: p.web ?? null })) },
      { name: "api", color: "#f1c40f", data: prSeries.map(p => ({ t: p.ts, v: p.api ?? null })) },
      { name: "db", color: "#c084fc", data: prSeries.map(p => ({ t: p.ts, v: p.db ?? null })) },
    ], { minY: 0, unit: "ms" });

    // Device connectivity table (selected device + its linked sensors only).
    const dWrap = document.getElementById("devices-wrap");
    if (!snap.devices.length) {
      dWrap.replaceChildren(el("div", { className: "empty" }, `No stream records for device ${dev}.`));
    } else {
      const tbody = el("tbody");
      for (const d of snap.devices) {
        const f = d.freshness;
        const sensorBad = d.sensor_ok === false;
        const stateText = f.reason + (f.heartbeat_expired ? " · heartbeat_expired" : "") + (sensorBad ? ` · sensor:${d.raw_status}` : "");
        tbody.appendChild(el("tr", null,
          el("td", { className: "mono" }, d.device_id, d.target_device_id ? el("div", { className: "muted" }, `→ ${d.target_device_id}`) : null),
          el("td", null, `${d.stream} (${d.source})`),
          el("td", { className: "mono" }, d.device_profile),
          el("td", null, badge(snap.provenance.db_provenance)),
          el("td", null, badge(f.state), sensorBad ? el("div", { style: "margin-top:3px;" }, badge("UNAVAILABLE", `SENSOR: ${d.raw_status}`)) : null),
          el("td", { className: "mono" }, fmtTime(d.received_at), el("div", { className: "muted" }, `${fmtAge(f.receipt_age_s)} (est ${f.estimated_age_s ?? "—"}s)`)),
          el("td", { className: "mono" }, `seq=${d.seq} · tx=${d.send_delay_s}s`, el("div", { className: "muted" }, d.session_id)),
          el("td", { className: "mono muted" }, stateText)
        ));
      }
      dWrap.replaceChildren(el("table", null,
        el("thead", null, el("tr", null,
          el("th", null, "Device"), el("th", null, "Stream"), el("th", null, "Profile"),
          el("th", null, "Provenance"), el("th", null, "Freshness"), el("th", null, "Last Seen"),
          el("th", null, "Session / Seq"), el("th", null, "Reason / Flags")
        )),
        tbody
      ));
    }

    const evWrap = document.getElementById("evaluator-wrap");
    if (snap.health.evaluator_streams.length) {
      evWrap.replaceChildren(
        el("div", { className: "muted", style: "font-size:11.5px;margin-bottom:4px;" }, "Global evaluator stream cursors (read-only, shared across devices):"),
        el("div", { style: "display:flex;gap:8px;flex-wrap:wrap;" },
          ...snap.health.evaluator_streams.map(es =>
            el("span", { className: "badge b-muted mono" }, `${es.stream_key}: id=${es.last_evaluated_id} (${fmtAge(es.age_s)})`)
          )
        )
      );
    } else {
      evWrap.replaceChildren();
    }

    // Tickets + close gate banner.
    const cg = snap.close_gate;
    const cgBanner = document.getElementById("close-gate-banner");
    cgBanner.className = cg.enabled ? "banner" : "banner warn";
    cgBanner.replaceChildren(
      el("div", null,
        el("strong", null, cg.enabled ? "Ticket closure: ENABLED" : `Ticket closure: DISABLED (${cg.reason})`),
        ` — ${cg.detail}`
      )
    );
    const tc = snap.tickets.counts;
    document.getElementById("ticket-counts").replaceChildren(
      el("span", { className: "badge b-bad" }, `OPEN: ${tc.OPEN}`),
      el("span", { className: "badge b-warn" }, `RECOVERED: ${tc.RECOVERED}`),
      el("span", { className: "badge b-ok" }, `CLOSED: ${tc.CLOSED}`)
    );
    reconcileTickets(snap.tickets.items || [], cg);

    // Notifications scoped to selected device's tickets.
    const nc = snap.notifications.counts;
    document.getElementById("notif-counts").replaceChildren(
      el("span", { className: "badge b-warn" }, `PENDING: ${nc.PENDING}`),
      el("span", { className: "badge b-info" }, `SENDING: ${nc.SENDING}`),
      el("span", { className: "badge b-ok" }, `SENT: ${nc.SENT}`),
      el("span", { className: "badge b-bad" }, `FAILED: ${nc.FAILED}`)
    );
    const nWrap = document.getElementById("notifs-wrap");
    if (!snap.notifications.items.length) {
      nWrap.replaceChildren(el("div", { className: "empty" }, `No notifications for device ${dev}.`));
    } else {
      const tbody = el("tbody");
      for (const n of snap.notifications.items) {
        tbody.appendChild(el("tr", null,
          el("td", { className: "mono" }, `#${n.id} (t#${n.ticket_id})`),
          el("td", { className: "mono" }, n.event_type),
          el("td", null, n.recipient_role),
          el("td", null, badge(n.delivery_status)),
          el("td", { className: "mono" }, `${n.attempt_count}/${n.max_attempts}`),
          el("td", null, n.subject),
          el("td", { className: "mono muted" }, n.sent_at ? fmtTime(n.sent_at) : `retry ${fmtTime(n.next_retry_at)}`),
          el("td", { className: "mono", style: n.last_error ? "color:#fca5a5;" : "color:var(--muted);" }, n.last_error || "—")
        ));
      }
      nWrap.replaceChildren(el("table", null,
        el("thead", null, el("tr", null,
          el("th", null, "ID"), el("th", null, "Event"), el("th", null, "Role"),
          el("th", null, "Status"), el("th", null, "Attempts"), el("th", null, "Subject"),
          el("th", null, "Sent / Next Retry"), el("th", null, "Last Error")
        )),
        tbody
      ));
    }
  }

  async function loadSnapshot(fromUser) {
    if (refreshInFlight) {
      if (fromUser) refreshQueued = true;
      return;
    }
    refreshInFlight = true;
    const mySeq = ++refreshSeq;
    const errBanner = document.getElementById("error-banner");
    const win = document.getElementById("window-select").value;
    const dev = document.getElementById("device-select").value || selectedDevice || "";
    const qs = new URLSearchParams({ window: win });
    if (dev) qs.set("device", dev);

    const ctrl = new AbortController();
    const abortTimer = setTimeout(() => ctrl.abort(), 4000);
    try {
      const resp = await fetch(`/api/dashboard?${qs.toString()}`, { cache: "no-store", signal: ctrl.signal });
      const data = await resp.json();
      if (mySeq !== refreshSeq) return;
      if (!resp.ok || data.ok === false) {
        errBanner.style.display = "flex";
        errBanner.textContent = `Dashboard error (${resp.status}): ${data.error || "failed to read database"}`;
        return;
      }
      errBanner.style.display = "none";
      renderSnapshot(data);
    } catch (err) {
      if (mySeq !== refreshSeq) return;
      errBanner.style.display = "flex";
      errBanner.textContent = err && err.name === "AbortError"
        ? "Dashboard refresh timed out (4s)."
        : `Failed to reach dashboard backend: ${err}`;
    } finally {
      clearTimeout(abortTimer);
      refreshInFlight = false;
      if (refreshQueued) {
        refreshQueued = false;
        loadSnapshot(false);
      }
    }
  }

  document.getElementById("device-select").addEventListener("change", () => {
    selectedDevice = document.getElementById("device-select").value;
    loadSnapshot(true);
  });
  document.getElementById("window-select").addEventListener("change", () => loadSnapshot(true));
  document.getElementById("refresh-now").addEventListener("click", () => loadSnapshot(true));
  document.getElementById("toggle-refresh").addEventListener("click", (e) => {
    paused = !paused;
    e.target.textContent = paused ? "Resume" : "Pause";
  });
  for (const btn of document.querySelectorAll("#ticket-tabs .tab")) {
    btn.addEventListener("click", () => {
      for (const b of document.querySelectorAll("#ticket-tabs .tab")) b.classList.remove("active");
      btn.classList.add("active");
      ticketFilter = btn.dataset.filter;
      applyTicketFilterOnly();
    });
  }

  loadSnapshot(false);
  timerId = setInterval(() => { if (!paused) loadSnapshot(false); }, REFRESH_MS);
  window.addEventListener("beforeunload", () => { if (timerId) clearInterval(timerId); });
})();
</script>
</body>
</html>
"""


def create_app(
    *,
    db_path: str | Path | None = None,
    api_url: str | None = None,
    api_db_path: str | Path | None = None,
    data_mode: str | None = None,
    default_device: str | None = None,
    simulated_probe_urls: list[str] | tuple[str, ...] | None = None,
    use_default_simulated_origins: bool = True,
    refresh_ms: int = 3000,
) -> Flask:
    app = Flask(__name__)
    resolved_db = Path(db_path or os.environ.get("AIOPS_DB_PATH") or DEFAULT_DB_PATH)
    resolved_api = validate_loopback_url(api_url or os.environ.get("AIOPS_INGEST_API_URL") or DEFAULT_API_URL)
    raw_api_db = api_db_path if api_db_path is not None else os.environ.get("AIOPS_API_DB_PATH")
    resolved_api_db = Path(raw_api_db) if (raw_api_db and str(raw_api_db).strip()) else None

    resolved_mode = (data_mode or os.environ.get("AIOPS_DATA_MODE") or "auto").strip().lower()
    if resolved_mode not in DATA_MODES:
        raise ValueError(f"invalid data_mode={resolved_mode!r} (expected one of {DATA_MODES})")

    env_sim = os.environ.get("AIOPS_SIMULATED_PROBE_URLS", "")
    extra_sim = list(simulated_probe_urls or ()) + [x.strip() for x in env_sim.split(",") if x.strip()]
    sim_origins = _normalize_simulated_origins(extra_sim, use_defaults=use_default_simulated_origins)

    eval_cfg = lab_evaluator.EvalConfig()
    csrf_token = secrets.token_urlsafe(32)

    app.config.update(
        DB_PATH=resolved_db,
        API_URL=resolved_api,
        API_DB_PATH=resolved_api_db,
        DATA_MODE=resolved_mode,
        DEFAULT_DEVICE=(default_device or os.environ.get("AIOPS_DEFAULT_DEVICE") or "").strip() or None,
        SIMULATED_ORIGINS=sim_origins,
        EVAL_CFG=eval_cfg,
        REFRESH_MS=max(1000, int(refresh_ms)),
        CSRF_TOKEN=csrf_token,
    )

    @app.after_request
    def _security_headers(resp: Response) -> Response:
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        nonce = getattr(resp, "_csp_nonce", None)
        script_src = f"'nonce-{nonce}'" if nonce else "'none'"
        resp.headers["Content-Security-Policy"] = (
            f"default-src 'self'; script-src {script_src}; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none';"
        )
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/healthz")
    def healthz():
        try:
            conn = _open_readonly_db(app.config["DB_PATH"])
            try:
                conn.execute("SELECT 1").fetchone()
            finally:
                conn.close()
            return jsonify({"ok": True, "service": "dashboard", "read_only": True}), 200
        except Exception as exc:
            return jsonify({"ok": False, "service": "dashboard", "error": f"{type(exc).__name__}"}), 503

    @app.get("/")
    def index():
        nonce = secrets.token_urlsafe(16)
        html = render_template_string(
            DASHBOARD_HTML,
            csrf_token=app.config["CSRF_TOKEN"],
            refresh_ms=app.config["REFRESH_MS"],
            csp_nonce=nonce,
        )
        resp = Response(html, mimetype="text/html")
        resp._csp_nonce = nonce  # type: ignore[attr-defined]
        return resp

    @app.get("/api/dashboard")
    def api_dashboard():
        win = request.args.get("window", "auto").strip().lower()
        req_device = request.args.get("device", "").strip() or None
        try:
            snap = _collect_dashboard_snapshot(
                db_path=app.config["DB_PATH"],
                api_url=app.config["API_URL"],
                api_db_path=app.config["API_DB_PATH"],
                data_mode=app.config["DATA_MODE"],
                requested_device=req_device,
                default_device=app.config["DEFAULT_DEVICE"],
                requested_window=win,
                simulated_origins=app.config["SIMULATED_ORIGINS"],
                eval_cfg=app.config["EVAL_CFG"],
            )
            return jsonify(snap), 200
        except FileNotFoundError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 503
        except sqlite3.Error as exc:
            return jsonify({"ok": False, "error": f"sqlite_error: {exc}"}), 503
        except Exception as exc:
            return jsonify({"ok": False, "error": f"{type(exc).__name__}: {exc}"}), 500

    @app.post("/api/tickets/<int:ticket_id>/close")
    def proxy_close_ticket(ticket_id: int):
        if ticket_id <= 0:
            return jsonify({"ok": False, "error": "invalid_ticket_id"}), 400

        origin = request.headers.get("Origin")
        if origin:
            o = urlparse(origin)
            h = urlparse(request.host_url)
            if (o.scheme, o.netloc) != (h.scheme, h.netloc):
                return jsonify({"ok": False, "error": "cross_origin_forbidden"}), 403

        provided_csrf = request.headers.get("X-CSRF-Token", "")
        if not provided_csrf or not hmac.compare_digest(provided_csrf, app.config["CSRF_TOKEN"]):
            return jsonify({"ok": False, "error": "invalid_csrf_token"}), 403

        # Re-verify loopback target, DB provenance, and same-DB gate BEFORE touching X-Token.
        try:
            safe_api = validate_loopback_url(app.config["API_URL"])
        except ValueError as exc:
            return jsonify({"ok": False, "error": "invalid_api_target", "detail": str(exc)}), 409

        db_prov, _ = _classify_db_provenance(app.config["DATA_MODE"], app.config["DB_PATH"])
        api_health = _check_api_health(safe_api, timeout_s=1.5)
        gate = _evaluate_close_gate(
            db_path=app.config["DB_PATH"],
            db_provenance=db_prov,
            api_db_path=app.config["API_DB_PATH"],
            api_health=api_health,
        )
        if not gate["enabled"]:
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": "ticket_closure_disabled",
                        "reason": gate["reason"],
                        "detail": gate["detail"],
                    }
                ),
                409,
            )

        # Verify ticket exists and is RECOVERED in the dashboard's DB before forwarding token.
        try:
            conn = _open_readonly_db(app.config["DB_PATH"])
            try:
                row = conn.execute("SELECT status FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
            finally:
                conn.close()
        except sqlite3.Error:
            return jsonify({"ok": False, "error": "database_unavailable"}), 503

        if row is None:
            return jsonify({"ok": False, "error": "ticket_not_found"}), 409
        if str(row["status"]) != "RECOVERED":
            return jsonify({"ok": False, "error": "ticket_not_recovered", "status": str(row["status"])}), 409

        token = request.headers.get("X-Token", "").strip()
        if not token:
            return jsonify({"ok": False, "error": "missing_operator_token"}), 401
        if len(token) > 512 or any(ord(ch) < 32 or ord(ch) == 127 for ch in token):
            return jsonify({"ok": False, "error": "invalid_operator_token_format"}), 400

        upstream_url = f"{safe_api}/api/tickets/{ticket_id}/close"
        req = Request(
            upstream_url,
            method="POST",
            data=b"{}",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Token": token,
            },
        )
        try:
            with _HTTP_OPENER.open(req, timeout=5.0) as resp:
                raw = resp.read(8192).decode("utf-8", errors="replace")
                try:
                    body = json.loads(raw)
                except json.JSONDecodeError:
                    return jsonify({"ok": False, "error": "invalid_upstream_response"}), 502
                return jsonify(body), int(resp.status)
        except HTTPError as exc:
            raw = exc.read(8192).decode("utf-8", errors="replace")
            try:
                body = json.loads(raw)
            except json.JSONDecodeError:
                body = {"ok": False, "error": f"upstream_http_{exc.code}"}
            return jsonify(body), int(exc.code)
        except TimeoutError:
            return jsonify({"ok": False, "error": "upstream_api_timeout"}), 504
        except URLError:
            return jsonify({"ok": False, "error": "upstream_api_unreachable"}), 502
        except Exception as exc:
            return jsonify({"ok": False, "error": f"proxy_error: {type(exc).__name__}"}), 502

    return app


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Local read-only Flask dashboard for AIOps lab")
    ap.add_argument("--db-path", default=os.environ.get("AIOPS_DB_PATH", str(DEFAULT_DB_PATH)))
    ap.add_argument("--api-url", default=os.environ.get("AIOPS_INGEST_API_URL", DEFAULT_API_URL))
    ap.add_argument(
        "--api-db-path",
        default=os.environ.get("AIOPS_API_DB_PATH", ""),
        help="Optional consistency-check path only; cannot independently verify the running API DB or enable closure",
    )
    ap.add_argument("--data-mode", choices=DATA_MODES, default=os.environ.get("AIOPS_DATA_MODE", "auto"))
    ap.add_argument("--default-device", default=os.environ.get("AIOPS_DEFAULT_DEVICE", ""))
    ap.add_argument("--simulated-probe-url", action="append", default=[])
    ap.add_argument("--no-default-simulated-origins", action="store_true")
    ap.add_argument("--host", default=os.environ.get("AIOPS_DASHBOARD_HOST", DEFAULT_HOST))
    ap.add_argument("--port", type=int, default=int(os.environ.get("AIOPS_DASHBOARD_PORT", str(DEFAULT_PORT))))
    ap.add_argument("--refresh-ms", type=int, default=3000)
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    safe_host = validate_loopback_host(args.host, port=args.port)
    app = create_app(
        db_path=args.db_path,
        api_url=args.api_url,
        api_db_path=args.api_db_path or None,
        data_mode=args.data_mode,
        default_device=args.default_device or None,
        simulated_probe_urls=args.simulated_probe_url,
        use_default_simulated_origins=not args.no_default_simulated_origins,
        refresh_ms=args.refresh_ms,
    )
    print(
        f"[dashboard] serving http://{safe_host}:{args.port} "
        f"db={Path(args.db_path).resolve()} (read-only) "
        f"api={app.config['API_URL']} mode={app.config['DATA_MODE']} "
        f"api_db_hint={'set' if app.config['API_DB_PATH'] else 'none'}",
        flush=True,
    )
    app.run(host=safe_host, port=args.port, debug=False, use_reloader=False, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
