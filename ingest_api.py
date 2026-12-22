from __future__ import annotations

import hmac
import ipaddress
import json
import math
import os
import re
import sqlite3
import stat
import sys
import time
from typing import Any
from urllib.parse import urlsplit

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

import db

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "data", "monitor.db")
DEFAULT_TOKENS_FILE = os.path.join(BASE_DIR, "config", "tokens.json")

ALLOWED_PROFILES = frozenset({"laptop_rehearsal", "pi4_prod"})
ALLOWED_SCOPES = frozenset({"metrics:write", "hardware:write", "probes:write", "tickets:close"})
ALLOWED_RAW_STATUSES = frozenset(
    {"ok", "sensor_disconnected", "power_on_reset_85c", "out_of_range", "missing", "read_error"}
)
PROBE_ORDER = ("gateway", "web", "api", "db")
APP_PROBE_ORDER = db.HTTP_PROBE_LAYERS
ALLOWED_PROBE_LAYERS = frozenset(PROBE_ORDER)
ALLOWED_PROBE_STATUSES = frozenset({"ok", "fail", "skipped"})
MASKED_BY_LAYER = {
    "gateway": "masked_by_gateway",
    "web": "masked_by_web",
    "api": "masked_by_api",
}
APP_MASKED_BY_LAYER = {
    "web": "masked_by_web",
    "api": "masked_by_api",
}
ALLOWED_SKIP_REASONS = frozenset(set(MASKED_BY_LAYER.values()) | {"not_configured"})

ID_RE = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z")
HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
MIN_TOKEN_LENGTH = 16
MAX_BODY_BYTES = 64 * 1024
INGEST_RETRY_AFTER_S = 1


class ValidationError(ValueError):
    """Raised when an incoming JSON payload fails schema or bounds validation."""


def _reject_constant(token: str) -> Any:
    raise ValidationError(f"Non-standard JSON constant not allowed: {token}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValidationError(f"Duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _validate_token_config(
    raw_config: Any,
) -> tuple[list[dict[str, Any]], dict[str, str], dict[str, str]]:
    if not isinstance(raw_config, dict):
        raise ValueError("Token config root must be a JSON object")

    raw_profiles = raw_config.get("device_profiles")
    if not isinstance(raw_profiles, dict) or not raw_profiles:
        raise ValueError("Token config must contain a non-empty 'device_profiles' mapping")
    device_profiles: dict[str, str] = {}
    for dev_id, profile in raw_profiles.items():
        if not isinstance(dev_id, str) or not ID_RE.fullmatch(dev_id):
            raise ValueError(f"Invalid device ID in 'device_profiles': {dev_id!r}")
        if not isinstance(profile, str) or profile not in ALLOWED_PROFILES:
            raise ValueError(
                f"Invalid profile for '{dev_id}' in 'device_profiles': must be one of {sorted(ALLOWED_PROFILES)}"
            )
        device_profiles[dev_id] = profile

    raw_targets = raw_config.get("sensor_targets", {})
    if not isinstance(raw_targets, dict):
        raise ValueError("Token config 'sensor_targets' must be an object mapping sensor_id -> target_device_id")
    sensor_targets: dict[str, str] = {}
    for sensor_id, target_id in raw_targets.items():
        if not isinstance(sensor_id, str) or sensor_id not in device_profiles:
            raise ValueError(f"Sensor '{sensor_id}' in 'sensor_targets' must be declared in 'device_profiles'")
        if not isinstance(target_id, str) or target_id not in device_profiles:
            raise ValueError(f"Target '{target_id}' for sensor '{sensor_id}' must be declared in 'device_profiles'")
        if sensor_id == target_id:
            raise ValueError(f"Sensor '{sensor_id}' cannot target itself in 'sensor_targets'")
        if device_profiles[sensor_id] != device_profiles[target_id]:
            raise ValueError(
                f"Profile mismatch in 'sensor_targets': sensor '{sensor_id}' "
                f"({device_profiles[sensor_id]}) != target '{target_id}' ({device_profiles[target_id]})"
            )
        sensor_targets[sensor_id] = target_id

    tokens = raw_config.get("tokens")
    if not isinstance(tokens, list) or not tokens:
        raise ValueError("Token config must contain a non-empty 'tokens' list")

    validated: list[dict[str, Any]] = []
    seen_secrets: set[str] = set()
    for idx, entry in enumerate(tokens):
        if not isinstance(entry, dict):
            raise ValueError(f"Token entry #{idx} must be an object")

        name = entry.get("name")
        token = entry.get("token")
        scopes = entry.get("scopes")
        devices = entry.get("devices")

        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"Token entry #{idx} has invalid 'name'")
        if not isinstance(token, str) or len(token) < MIN_TOKEN_LENGTH:
            raise ValueError(f"Token entry '{name}' token must be a string of at least {MIN_TOKEN_LENGTH} chars")
        if token in seen_secrets:
            raise ValueError(f"Duplicate token value detected for entry '{name}'")
        seen_secrets.add(token)

        if not isinstance(scopes, list) or not scopes or not all(isinstance(s, str) for s in scopes):
            raise ValueError(f"Token entry '{name}' must have a non-empty list of 'scopes'")
        unknown_scopes = set(scopes) - ALLOWED_SCOPES
        if unknown_scopes:
            raise ValueError(f"Token entry '{name}' has unknown scopes: {sorted(unknown_scopes)}")

        if not isinstance(devices, list) or not devices or not all(isinstance(d, str) for d in devices):
            raise ValueError(f"Token entry '{name}' must have a non-empty list of 'devices'")
        for dev in devices:
            if dev == "*":
                continue
            if not ID_RE.fullmatch(dev):
                raise ValueError(f"Token entry '{name}' has invalid device pattern: {dev!r}")
            if dev not in device_profiles:
                raise ValueError(f"Token entry '{name}' references undeclared device '{dev}' not in 'device_profiles'")

        validated.append(
            {
                "name": name.strip(),
                "token": token,
                "token_bytes": token.encode("utf-8"),
                "scopes": frozenset(scopes),
                "devices": frozenset(devices),
            }
        )
    return validated, device_profiles, sensor_targets


def load_config_from_env_or_file() -> tuple[list[dict[str, Any]], dict[str, str], dict[str, str]]:
    """Fail-closed config loader. Prefers AIOPS_TOKENS_JSON env var, otherwise AIOPS_TOKENS_FILE."""
    env_json = os.environ.get("AIOPS_TOKENS_JSON")
    if env_json is not None:
        return _validate_token_config(json.loads(env_json))

    tokens_path = os.environ.get("AIOPS_TOKENS_FILE", DEFAULT_TOKENS_FILE)
    if not os.path.isfile(tokens_path):
        raise RuntimeError(f"Token config file not found: {tokens_path}")

    mode = os.stat(tokens_path).st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        print(
            f"WARNING: {tokens_path} is accessible to group/others; recommend chmod 600.",
            file=sys.stderr,
        )

    with open(tokens_path, "r", encoding="utf-8") as fh:
        return _validate_token_config(json.load(fh))


def _check_keys(data: dict[str, Any], required: set[str], optional: set[str]) -> None:
    keys = set(data.keys())
    unknown = keys - (required | optional)
    if unknown:
        raise ValidationError(f"Unknown field(s): {', '.join(sorted(unknown))}")
    missing = required - keys
    if missing:
        raise ValidationError(f"Missing required field(s): {', '.join(sorted(missing))}")


def _validate_id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise ValidationError(f"'{field}' must match {ID_RE.pattern}")
    return value


def _validate_profile(value: Any) -> str:
    if not isinstance(value, str) or value not in ALLOWED_PROFILES:
        raise ValidationError(f"'device_profile' must be one of {sorted(ALLOWED_PROFILES)}")
    return value


def _validate_int(
    value: Any,
    field: str,
    *,
    min_val: int,
    max_val: int = db.MAX_SQLITE_INT,
    nullable: bool = False,
) -> int | None:
    if value is None:
        if nullable:
            return None
        raise ValidationError(f"'{field}' cannot be null")
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"'{field}' must be an integer")
    if value < min_val or value > max_val:
        raise ValidationError(f"'{field}' must be between {min_val} and {max_val}")
    return value


def _validate_float(
    value: Any,
    field: str,
    *,
    min_val: float,
    max_val: float | None = None,
    nullable: bool = False,
) -> float | None:
    if value is None:
        if nullable:
            return None
        raise ValidationError(f"'{field}' cannot be null")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"'{field}' must be a finite number")
    try:
        num = float(value)
    except (OverflowError, ValueError) as exc:
        raise ValidationError(f"'{field}' must be a finite number") from exc
    if not math.isfinite(num):
        raise ValidationError(f"'{field}' must be a finite number")
    if num < min_val or (max_val is not None and num > max_val):
        bound_desc = f"[{min_val}, {max_val}]" if max_val is not None else f">= {min_val}"
        raise ValidationError(f"'{field}' must be in {bound_desc}")
    return num


def _validate_disk_path(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 255:
        raise ValidationError("'disk_path' must be a non-empty string up to 255 chars")
    if not value.startswith("/") or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValidationError("'disk_path' must be an absolute path without control chars")
    return value


def _validate_url_optional(value: Any, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > 300:
        raise ValidationError(f"'{field}' must be null or a non-empty string up to 300 chars")
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in value):
        raise ValidationError(f"'{field}' must not contain whitespace or control chars")
    try:
        parts = urlsplit(value)
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ValidationError(f"'{field}' is not a valid http/https URL") from exc

    if parts.scheme not in ("http", "https") or not parts.netloc or not hostname:
        raise ValidationError(f"'{field}' must be a valid http/https URL with a hostname")
    if parts.username is not None or parts.password is not None:
        raise ValidationError(f"'{field}' must not contain embedded credentials")
    if parts.netloc.endswith(":"):
        raise ValidationError(f"'{field}' has an empty port")
    if port is not None and not (1 <= port <= 65535):
        raise ValidationError(f"'{field}' port must be between 1 and 65535")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        host_check = hostname[:-1] if hostname.endswith(".") else hostname
        if not host_check or len(host_check) > 253:
            raise ValidationError(f"'{field}' has an invalid hostname")
        if not all(HOST_LABEL_RE.fullmatch(label) for label in host_check.split(".")):
            raise ValidationError(f"'{field}' has an invalid hostname")

    return value


def _validate_error_detail(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 300:
        raise ValidationError("'error_detail' must be null or a string up to 300 chars")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValidationError("'error_detail' must not contain control chars")
    return value


def _validate_metrics(data: dict[str, Any]) -> dict[str, Any]:
    required = {
        "device_id", "device_profile", "boot_id", "session_id", "seq",
        "collected_at", "send_delay_s", "cpu", "ram", "disk",
    }
    optional = {"device_uptime_s", "disk_path", "temp", "rx", "tx"}
    _check_keys(data, required, optional)

    return {
        "device_id": _validate_id(data["device_id"], "device_id"),
        "device_profile": _validate_profile(data["device_profile"]),
        "source": "agent",
        "boot_id": _validate_id(data["boot_id"], "boot_id"),
        "session_id": _validate_id(data["session_id"], "session_id"),
        "seq": _validate_int(data["seq"], "seq", min_val=0),
        "device_uptime_s": _validate_float(data.get("device_uptime_s"), "device_uptime_s", min_val=0.0, nullable=True),
        "collected_at": _validate_float(data["collected_at"], "collected_at", min_val=0.0, nullable=False),
        "send_delay_s": _validate_float(data["send_delay_s"], "send_delay_s", min_val=0.0, nullable=False),
        "cpu": _validate_float(data["cpu"], "cpu", min_val=0.0, max_val=100.0),
        "ram": _validate_float(data["ram"], "ram", min_val=0.0, max_val=100.0),
        "disk": _validate_float(data["disk"], "disk", min_val=0.0, max_val=100.0),
        "disk_path": _validate_disk_path(data["disk_path"]) if "disk_path" in data else "/",
        "temp": _validate_float(data.get("temp"), "temp", min_val=-55.0, max_val=150.0, nullable=True),
        "rx": _validate_int(data.get("rx"), "rx", min_val=0, nullable=True),
        "tx": _validate_int(data.get("tx"), "tx", min_val=0, nullable=True),
    }


def _validate_hardware(data: dict[str, Any]) -> dict[str, Any]:
    required = {
        "device_id",
        "target_device_id",
        "device_profile",
        "boot_id",
        "session_id",
        "seq",
        "collected_at",
        "send_delay_s",
        "surface",
        "sensor_ok",
        "voltage",
        "current",
    }
    optional = {"device_uptime_s", "raw_status"}
    _check_keys(data, required, optional)

    sensor_ok = data["sensor_ok"]
    if not isinstance(sensor_ok, bool):
        raise ValidationError("'sensor_ok' must be a boolean")

    surface = _validate_float(data["surface"], "surface", min_val=-55.0, max_val=125.0, nullable=True)
    if sensor_ok and surface is None:
        raise ValidationError("'sensor_ok' cannot be true when 'surface' is null")
    if not sensor_ok and surface is not None:
        raise ValidationError("'surface' must be null when 'sensor_ok' is false")

    if "raw_status" not in data:
        raw_status = "ok" if sensor_ok else "missing"
    else:
        raw_status = data["raw_status"]
        if not isinstance(raw_status, str) or raw_status not in ALLOWED_RAW_STATUSES:
            raise ValidationError(f"'raw_status' must be one of {sorted(ALLOWED_RAW_STATUSES)}")

    if sensor_ok and raw_status != "ok":
        raise ValidationError("'raw_status' must be 'ok' when 'sensor_ok' is true")
    if not sensor_ok and raw_status == "ok":
        raise ValidationError("'raw_status' cannot be 'ok' when 'sensor_ok' is false")

    return {
        "device_id": _validate_id(data["device_id"], "device_id"),
        "target_device_id": _validate_id(data["target_device_id"], "target_device_id"),
        "device_profile": _validate_profile(data["device_profile"]),
        "source": "serial_bridge",
        "boot_id": _validate_id(data["boot_id"], "boot_id"),
        "session_id": _validate_id(data["session_id"], "session_id"),
        "seq": _validate_int(data["seq"], "seq", min_val=0),
        "device_uptime_s": _validate_float(data.get("device_uptime_s"), "device_uptime_s", min_val=0.0, nullable=True),
        "collected_at": _validate_float(data["collected_at"], "collected_at", min_val=0.0, nullable=False),
        "send_delay_s": _validate_float(data["send_delay_s"], "send_delay_s", min_val=0.0, nullable=False),
        "surface": surface,
        "sensor_ok": sensor_ok,
        "voltage": _validate_float(data["voltage"], "voltage", min_val=0.0, max_val=60.0, nullable=True),
        "current": _validate_float(data["current"], "current", min_val=0.0, max_val=50.0, nullable=True),
        "raw_status": raw_status,
    }


def _validate_probes(data: dict[str, Any]) -> dict[str, Any]:
    required = {
        "device_id", "device_profile", "session_id", "seq",
        "collected_at", "send_delay_s", "probe_cycle_id", "checks",
    }
    optional = set()
    _check_keys(data, required, optional)

    checks_raw = data["checks"]
    if not isinstance(checks_raw, list) or not (1 <= len(checks_raw) <= len(ALLOWED_PROBE_LAYERS)):
        raise ValidationError(f"'checks' must be a list of 1 to {len(ALLOWED_PROBE_LAYERS)} probe objects")

    seen_layers: set[str] = set()
    checks: list[dict[str, Any]] = []
    for item in checks_raw:
        if not isinstance(item, dict):
            raise ValidationError("Each item in 'checks' must be a JSON object")
        _check_keys(
            item,
            {"layer", "status", "ok"},
            {"target_url", "http_status", "latency_ms", "error_detail", "skip_reason"},
        )

        layer = item["layer"]
        if not isinstance(layer, str) or layer not in ALLOWED_PROBE_LAYERS:
            raise ValidationError(f"'layer' must be one of {sorted(ALLOWED_PROBE_LAYERS)}")
        if layer in seen_layers:
            raise ValidationError(f"Duplicate probe layer in cycle: {layer}")
        seen_layers.add(layer)

        status = item["status"]
        if not isinstance(status, str) or status not in ALLOWED_PROBE_STATUSES:
            raise ValidationError(f"'status' must be one of {sorted(ALLOWED_PROBE_STATUSES)}")

        ok_val = item["ok"]
        if status == "skipped":
            if ok_val is not None:
                raise ValidationError("'ok' must be null when probe 'status' is 'skipped'")
        elif not isinstance(ok_val, bool):
            raise ValidationError("'ok' must be a boolean when probe 'status' is 'ok' or 'fail'")

        http_status = _validate_int(
            item.get("http_status"), "http_status", min_val=100, max_val=599, nullable=True
        )
        latency_ms = _validate_float(item.get("latency_ms"), "latency_ms", min_val=0.0, nullable=True)
        error_detail = _validate_error_detail(item.get("error_detail"))
        skip_reason = item.get("skip_reason")
        if skip_reason is not None and (
            not isinstance(skip_reason, str) or skip_reason not in ALLOWED_SKIP_REASONS
        ):
            raise ValidationError(f"'skip_reason' must be null or one of {sorted(ALLOWED_SKIP_REASONS)}")

        if status == "ok":
            if ok_val is not True:
                raise ValidationError("'ok' must be true when probe 'status' is 'ok'")
            if error_detail is not None:
                raise ValidationError("'error_detail' must be null when probe 'status' is 'ok'")
            if skip_reason is not None:
                raise ValidationError("'skip_reason' must be null when probe 'status' is 'ok'")
            if layer in db.HTTP_PROBE_LAYERS and http_status is None:
                raise ValidationError(
                    f"'http_status' (200..299) is required when layer '{layer}' has status='ok'"
                )
            if http_status is not None and not (200 <= http_status <= 299):
                raise ValidationError("'http_status' must be in 200..299 when probe 'status' is 'ok'")
        elif status == "fail":
            if ok_val is not False:
                raise ValidationError("'ok' must be false when probe 'status' is 'fail'")
            if skip_reason is not None:
                raise ValidationError("'skip_reason' must be null when probe 'status' is 'fail'")
            has_http_failure = http_status is not None and not (200 <= http_status <= 299)
            has_error_detail = error_detail is not None and error_detail.strip() != ""
            if not (has_http_failure or has_error_detail):
                raise ValidationError(
                    "Failed probe must include a non-2xx 'http_status' or a non-empty 'error_detail'"
                )
        else:  # skipped
            if http_status is not None or latency_ms is not None or error_detail is not None:
                raise ValidationError(
                    "Skipped probe must set 'http_status', 'latency_ms', and 'error_detail' to null"
                )
            if skip_reason is None:
                raise ValidationError("Skipped probe must specify a valid 'skip_reason'")

        checks.append(
            {
                "layer": layer,
                "target_url": _validate_url_optional(item.get("target_url"), "target_url"),
                "status": status,
                "ok": ok_val,
                "http_status": http_status,
                "latency_ms": latency_ms,
                "error_detail": error_detail,
                "skip_reason": skip_reason,
            }
        )

    # Enforce cascading masking across application layers (web -> api -> db).
    # A gateway probe failure does NOT automatically mask server checks.
    by_layer = {chk["layer"]: chk for chk in checks}
    for i, upstream in enumerate(APP_PROBE_ORDER):
        up_chk = by_layer.get(upstream)
        if up_chk is not None and up_chk["status"] == "fail":
            expected_reason = APP_MASKED_BY_LAYER.get(upstream)
            if expected_reason is not None:
                for downstream in APP_PROBE_ORDER[i + 1 :]:
                    dn_chk = by_layer.get(downstream)
                    if dn_chk is not None and (
                        dn_chk["status"] != "skipped" or dn_chk["skip_reason"] != expected_reason
                    ):
                        raise ValidationError(
                            f"Layer '{downstream}' must be status='skipped' with "
                            f"skip_reason='{expected_reason}' when '{upstream}' fails"
                        )

    for chk in checks:
        reason = chk["skip_reason"]
        if reason is not None and reason.startswith("masked_by_"):
            blocker = reason.removeprefix("masked_by_")
            if PROBE_ORDER.index(blocker) >= PROBE_ORDER.index(chk["layer"]):
                raise ValidationError(f"Layer '{chk['layer']}' cannot be masked by '{blocker}'")
            blocker_chk = by_layer.get(blocker)
            if blocker_chk is None or blocker_chk["status"] != "fail":
                raise ValidationError(
                    f"Layer '{chk['layer']}' skip_reason='{reason}' requires '{blocker}' to be present with status='fail'"
                )

    checks.sort(key=lambda c: PROBE_ORDER.index(c["layer"]))

    return {
        "device_id": _validate_id(data["device_id"], "device_id"),
        "device_profile": _validate_profile(data["device_profile"]),
        "source": "probe_runner",
        "session_id": _validate_id(data["session_id"], "session_id"),
        "seq": _validate_int(data["seq"], "seq", min_val=0),
        "probe_cycle_id": _validate_id(data["probe_cycle_id"], "probe_cycle_id"),
        "collected_at": _validate_float(data["collected_at"], "collected_at", min_val=0.0, nullable=False),
        "send_delay_s": _validate_float(data["send_delay_s"], "send_delay_s", min_val=0.0, nullable=False),
        "checks": checks,
    }


def _classify_delay(
    conn: sqlite3.Connection,
    table: str,
    device_id: str,
    source: str,
    session_id: str,
    seq: int,
    send_delay_s: float | None,
) -> tuple[int, str | None]:
    # table and source are strictly internal constants from callers below.
    row = conn.execute(
        f"""
        SELECT MAX(seq) AS max_seq
        FROM {table}
        WHERE device_id = ? AND source = ? AND session_id = ?
        """,
        (device_id, source, session_id),
    ).fetchone()
    max_seq = row["max_seq"] if row is not None else None
    if max_seq is not None and seq < max_seq:
        return 1, "out_of_order"
    if send_delay_s is not None and send_delay_s > db.MAX_FRESH_SAMPLE_AGE_S:
        return 1, "send_delay"
    return 0, None


def _hash_without_retry_metadata(clean: dict[str, Any]) -> str:
    # Exclude send_delay_s so idempotent retries with updated elapsed delay still deduplicate.
    canonical = {k: v for k, v in clean.items() if k != "send_delay_s"}
    return db.canonical_payload_hash(canonical)


def _is_busy_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _busy_response():
    resp = jsonify({"ok": False, "error": "database_busy", "retry_after_s": INGEST_RETRY_AFTER_S})
    resp.headers["Retry-After"] = str(INGEST_RETRY_AFTER_S)
    return resp, 503


def create_app(
    db_path: str | None = None,
    config: dict[str, Any] | None = None,
) -> Flask:
    resolved_db = db_path or os.environ.get("AIOPS_DB_PATH", DEFAULT_DB_PATH)
    if config is not None:
        tokens, device_profiles, sensor_targets = _validate_token_config(config)
    else:
        tokens, device_profiles, sensor_targets = load_config_from_env_or_file()
    db.init_db(resolved_db)

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
    app.config["DB_PATH"] = resolved_db

    def _authenticate(required_scope: str) -> tuple[dict[str, Any] | None, tuple[Any, int] | None]:
        provided = request.headers.get("X-Token")
        if not provided:
            return None, (jsonify({"ok": False, "error": "missing_token"}), 401)
        provided_bytes = provided.encode("utf-8")

        matched: dict[str, Any] | None = None
        for entry in tokens:
            if hmac.compare_digest(provided_bytes, entry["token_bytes"]):
                matched = entry

        if matched is None:
            return None, (jsonify({"ok": False, "error": "invalid_token"}), 401)
        if required_scope not in matched["scopes"]:
            return None, (jsonify({"ok": False, "error": "forbidden_scope"}), 403)
        return matched, None

    def _device_allowed(token_entry: dict[str, Any], device_id: str) -> bool:
        allowed = token_entry["devices"]
        return "*" in allowed or device_id in allowed

    def _authorize_device_identity(
        token_entry: dict[str, Any], device_id: str, claimed_profile: str
    ) -> tuple[Any, int] | None:
        expected_profile = device_profiles.get(device_id)
        if expected_profile is None:
            return jsonify({"ok": False, "error": "unknown_device_identity"}), 403
        if not _device_allowed(token_entry, device_id):
            return jsonify({"ok": False, "error": "forbidden_device"}), 403
        if claimed_profile != expected_profile:
            return jsonify({"ok": False, "error": "device_profile_mismatch"}), 403
        return None

    def _parse_json_object() -> tuple[dict[str, Any] | None, tuple[Any, int] | None]:
        if request.mimetype != "application/json":
            return None, (jsonify({"ok": False, "error": "unsupported_media_type"}), 415)
        raw = request.get_data(cache=False, as_text=False)
        if not raw:
            return None, (jsonify({"ok": False, "error": "empty_body"}), 400)
        try:
            text = raw.decode("utf-8", errors="strict")
            parsed = json.loads(
                text,
                parse_constant=_reject_constant,
                object_pairs_hook=_reject_duplicate_keys,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
            return None, (jsonify({"ok": False, "error": "invalid_json", "detail": str(exc)}), 400)
        if not isinstance(parsed, dict):
            return None, (jsonify({"ok": False, "error": "invalid_json", "detail": "root must be an object"}), 400)
        return parsed, None

    @app.errorhandler(HTTPException)
    def handle_http_exception(exc: HTTPException):
        return jsonify({"ok": False, "error": exc.name.lower().replace(" ", "_")}), exc.code

    @app.get("/healthz")
    def healthz():
        conn = db.get_connection(resolved_db, busy_timeout_ms=db.INGEST_BUSY_TIMEOUT_MS)
        try:
            conn.execute("SELECT 1").fetchone()
            return jsonify({"ok": True, "db": "ok"}), 200
        except sqlite3.OperationalError as exc:
            if _is_busy_error(exc):
                return _busy_response()
            return jsonify({"ok": False, "error": "database_unavailable"}), 500
        finally:
            conn.close()

    @app.post("/api/metrics")
    def ingest_metrics():
        token_entry, err = _authenticate("metrics:write")
        if err is not None:
            return err
        raw_obj, err = _parse_json_object()
        if err is not None:
            return err
        try:
            clean = _validate_metrics(raw_obj)
        except ValidationError as exc:
            return jsonify({"ok": False, "error": "validation_error", "detail": str(exc)}), 400

        err = _authorize_device_identity(token_entry, clean["device_id"], clean["device_profile"])
        if err is not None:
            return err

        payload_hash = _hash_without_retry_metadata(clean)
        received_at = time.time()

        conn = db.get_connection(resolved_db, busy_timeout_ms=db.INGEST_BUSY_TIMEOUT_MS)
        try:
            with db.write_transaction(conn):
                is_delayed, delay_reason = _classify_delay(
                    conn,
                    "telemetry",
                    clean["device_id"],
                    "agent",
                    clean["session_id"],
                    clean["seq"],
                    clean["send_delay_s"],
                )
                cur = conn.execute(
                    """
                    INSERT INTO telemetry (
                        received_at, collected_at, send_delay_s, is_delayed, delay_reason,
                        device_id, device_profile, source,
                        boot_id, session_id, seq, device_uptime_s,
                        cpu, ram, disk, disk_path, temp, rx, tx, payload_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'agent', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(device_id, source, session_id, seq) DO NOTHING
                    """,
                    (
                        received_at,
                        clean["collected_at"],
                        clean["send_delay_s"],
                        is_delayed,
                        delay_reason,
                        clean["device_id"],
                        clean["device_profile"],
                        clean["boot_id"],
                        clean["session_id"],
                        clean["seq"],
                        clean["device_uptime_s"],
                        clean["cpu"],
                        clean["ram"],
                        clean["disk"],
                        clean["disk_path"],
                        clean["temp"],
                        clean["rx"],
                        clean["tx"],
                        payload_hash,
                    ),
                )
                if cur.rowcount == 1:
                    return (
                        jsonify(
                            {
                                "ok": True,
                                "duplicate": False,
                                "id": cur.lastrowid,
                                "is_delayed": bool(is_delayed),
                                "delay_reason": delay_reason,
                            }
                        ),
                        200,
                    )

                existing = conn.execute(
                    """
                    SELECT id, payload_hash, is_delayed, delay_reason
                    FROM telemetry
                    WHERE device_id = ? AND source = 'agent' AND session_id = ? AND seq = ?
                    """,
                    (clean["device_id"], clean["session_id"], clean["seq"]),
                ).fetchone()
                if existing is None:
                    return jsonify({"ok": False, "error": "conflict_lookup_failed"}), 500
                if existing["payload_hash"] == payload_hash:
                    return (
                        jsonify(
                            {
                                "ok": True,
                                "duplicate": True,
                                "id": existing["id"],
                                "is_delayed": bool(existing["is_delayed"]),
                                "delay_reason": existing["delay_reason"],
                            }
                        ),
                        200,
                    )
                return (
                    jsonify(
                        {
                            "ok": False,
                            "error": "idempotency_conflict",
                            "detail": "same (device_id, source, session_id, seq) received with different payload",
                        }
                    ),
                    409,
                )
        except sqlite3.OperationalError as exc:
            if _is_busy_error(exc):
                return _busy_response()
            print(f"ERROR /api/metrics sqlite OperationalError: {exc}", file=sys.stderr)
            return jsonify({"ok": False, "error": "database_error"}), 500
        except sqlite3.IntegrityError as exc:
            return jsonify({"ok": False, "error": "integrity_error", "detail": str(exc)}), 409
        finally:
            conn.close()

    @app.post("/api/hardware")
    def ingest_hardware():
        token_entry, err = _authenticate("hardware:write")
        if err is not None:
            return err
        raw_obj, err = _parse_json_object()
        if err is not None:
            return err
        try:
            clean = _validate_hardware(raw_obj)
        except ValidationError as exc:
            return jsonify({"ok": False, "error": "validation_error", "detail": str(exc)}), 400

        err = _authorize_device_identity(token_entry, clean["device_id"], clean["device_profile"])
        if err is not None:
            return err

        expected_target = sensor_targets.get(clean["device_id"])
        if expected_target is None:
            return jsonify({"ok": False, "error": "sensor_target_not_configured"}), 403
        if clean["target_device_id"] != expected_target:
            return jsonify({"ok": False, "error": "sensor_target_mismatch"}), 403
        if device_profiles.get(clean["target_device_id"]) != clean["device_profile"]:
            return jsonify({"ok": False, "error": "device_profile_mismatch"}), 403

        payload_hash = _hash_without_retry_metadata(clean)
        received_at = time.time()

        conn = db.get_connection(resolved_db, busy_timeout_ms=db.INGEST_BUSY_TIMEOUT_MS)
        try:
            with db.write_transaction(conn):
                is_delayed, delay_reason = _classify_delay(
                    conn,
                    "hardware_telemetry",
                    clean["device_id"],
                    "serial_bridge",
                    clean["session_id"],
                    clean["seq"],
                    clean["send_delay_s"],
                )
                cur = conn.execute(
                    """
                    INSERT INTO hardware_telemetry (
                        received_at, collected_at, send_delay_s, is_delayed, delay_reason,
                        device_id, target_device_id, device_profile, source,
                        boot_id, session_id, seq, device_uptime_s,
                        surface, sensor_ok, voltage, current, raw_status, payload_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'serial_bridge', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(device_id, source, session_id, seq) DO NOTHING
                    """,
                    (
                        received_at,
                        clean["collected_at"],
                        clean["send_delay_s"],
                        is_delayed,
                        delay_reason,
                        clean["device_id"],
                        clean["target_device_id"],
                        clean["device_profile"],
                        clean["boot_id"],
                        clean["session_id"],
                        clean["seq"],
                        clean["device_uptime_s"],
                        clean["surface"],
                        1 if clean["sensor_ok"] else 0,
                        clean["voltage"],
                        clean["current"],
                        clean["raw_status"],
                        payload_hash,
                    ),
                )
                if cur.rowcount == 1:
                    return (
                        jsonify(
                            {
                                "ok": True,
                                "duplicate": False,
                                "id": cur.lastrowid,
                                "is_delayed": bool(is_delayed),
                                "delay_reason": delay_reason,
                            }
                        ),
                        200,
                    )

                existing = conn.execute(
                    """
                    SELECT id, payload_hash, is_delayed, delay_reason
                    FROM hardware_telemetry
                    WHERE device_id = ? AND source = 'serial_bridge' AND session_id = ? AND seq = ?
                    """,
                    (clean["device_id"], clean["session_id"], clean["seq"]),
                ).fetchone()
                if existing is None:
                    return jsonify({"ok": False, "error": "conflict_lookup_failed"}), 500
                if existing["payload_hash"] == payload_hash:
                    return (
                        jsonify(
                            {
                                "ok": True,
                                "duplicate": True,
                                "id": existing["id"],
                                "is_delayed": bool(existing["is_delayed"]),
                                "delay_reason": existing["delay_reason"],
                            }
                        ),
                        200,
                    )
                return (
                    jsonify(
                        {
                            "ok": False,
                            "error": "idempotency_conflict",
                            "detail": "same (device_id, source, session_id, seq) received with different payload",
                        }
                    ),
                    409,
                )
        except sqlite3.OperationalError as exc:
            if _is_busy_error(exc):
                return _busy_response()
            print(f"ERROR /api/hardware sqlite OperationalError: {exc}", file=sys.stderr)
            return jsonify({"ok": False, "error": "database_error"}), 500
        except sqlite3.IntegrityError as exc:
            return jsonify({"ok": False, "error": "integrity_error", "detail": str(exc)}), 409
        finally:
            conn.close()

    @app.post("/api/probes")
    def ingest_probes():
        token_entry, err = _authenticate("probes:write")
        if err is not None:
            return err
        raw_obj, err = _parse_json_object()
        if err is not None:
            return err
        try:
            clean = _validate_probes(raw_obj)
        except ValidationError as exc:
            return jsonify({"ok": False, "error": "validation_error", "detail": str(exc)}), 400

        err = _authorize_device_identity(token_entry, clean["device_id"], clean["device_profile"])
        if err is not None:
            return err

        payload_hash = _hash_without_retry_metadata(clean)
        received_at = time.time()

        conn = db.get_connection(resolved_db, busy_timeout_ms=db.INGEST_BUSY_TIMEOUT_MS)
        try:
            with db.write_transaction(conn):
                is_delayed, delay_reason = _classify_delay(
                    conn,
                    "probe_cycles",
                    clean["device_id"],
                    "probe_runner",
                    clean["session_id"],
                    clean["seq"],
                    clean["send_delay_s"],
                )
                cur = conn.execute(
                    """
                    INSERT INTO probe_cycles (
                        received_at, collected_at, send_delay_s, is_delayed, delay_reason,
                        probe_cycle_id, device_id, device_profile,
                        source, session_id, seq, payload_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'probe_runner', ?, ?, ?)
                    ON CONFLICT(device_id, source, session_id, seq) DO NOTHING
                    """,
                    (
                        received_at,
                        clean["collected_at"],
                        clean["send_delay_s"],
                        is_delayed,
                        delay_reason,
                        clean["probe_cycle_id"],
                        clean["device_id"],
                        clean["device_profile"],
                        clean["session_id"],
                        clean["seq"],
                        payload_hash,
                    ),
                )
                if cur.rowcount == 1:
                    cycle_row_id = cur.lastrowid
                    conn.executemany(
                        """
                        INSERT INTO probe_results (
                            cycle_id, layer, target_url, status, ok, http_status,
                            latency_ms, error_detail, skip_reason
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                cycle_row_id,
                                chk["layer"],
                                chk["target_url"],
                                chk["status"],
                                None if chk["ok"] is None else (1 if chk["ok"] else 0),
                                chk["http_status"],
                                chk["latency_ms"],
                                chk["error_detail"],
                                chk["skip_reason"],
                            )
                            for chk in clean["checks"]
                        ],
                    )
                    return (
                        jsonify(
                            {
                                "ok": True,
                                "duplicate": False,
                                "id": cycle_row_id,
                                "is_delayed": bool(is_delayed),
                                "delay_reason": delay_reason,
                                "layer_health": db.classify_probe_cycle(clean["checks"]),
                            }
                        ),
                        200,
                    )

                existing = conn.execute(
                    """
                    SELECT id, payload_hash, is_delayed, delay_reason
                    FROM probe_cycles
                    WHERE device_id = ? AND source = 'probe_runner' AND session_id = ? AND seq = ?
                    """,
                    (clean["device_id"], clean["session_id"], clean["seq"]),
                ).fetchone()
                if existing is None:
                    return jsonify({"ok": False, "error": "conflict_lookup_failed"}), 500
                if existing["payload_hash"] == payload_hash:
                    return (
                        jsonify(
                            {
                                "ok": True,
                                "duplicate": True,
                                "id": existing["id"],
                                "is_delayed": bool(existing["is_delayed"]),
                                "delay_reason": existing["delay_reason"],
                                "layer_health": db.classify_probe_cycle(clean["checks"]),
                            }
                        ),
                        200,
                    )
                return (
                    jsonify(
                        {
                            "ok": False,
                            "error": "idempotency_conflict",
                            "detail": "same (device_id, source, session_id, seq) received with different payload",
                        }
                    ),
                    409,
                )
        except sqlite3.OperationalError as exc:
            if _is_busy_error(exc):
                return _busy_response()
            print(f"ERROR /api/probes sqlite OperationalError: {exc}", file=sys.stderr)
            return jsonify({"ok": False, "error": "database_error"}), 500
        except sqlite3.IntegrityError:
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": "probe_cycle_id_conflict",
                        "detail": "probe_cycle_id already exists under a different sequence identity",
                    }
                ),
                409,
            )
        finally:
            conn.close()

    @app.post("/api/tickets/<int:ticket_id>/close")
    def close_ticket(ticket_id: int):
        token_entry, err = _authenticate("tickets:close")
        if err is not None:
            return err

        now = time.time()
        conn = db.get_connection(resolved_db, busy_timeout_ms=db.INGEST_BUSY_TIMEOUT_MS)
        try:
            with db.write_transaction(conn):
                row = conn.execute(
                    """
                    SELECT id, device_id, owner, status
                    FROM tickets
                    WHERE id = ?
                    """,
                    (ticket_id,),
                ).fetchone()
                if row is None:
                    return jsonify({"ok": False, "error": "ticket_not_found"}), 409
                if not _device_allowed(token_entry, row["device_id"]):
                    return jsonify({"ok": False, "error": "forbidden_device"}), 403
                if row["status"] != "RECOVERED":
                    return (
                        jsonify(
                            {
                                "ok": False,
                                "error": "ticket_not_recovered",
                                "status": row["status"],
                            }
                        ),
                        409,
                    )

                conn.execute(
                    """
                    UPDATE tickets
                    SET status = 'CLOSED', updated_at = ?, closed_at = ?
                    WHERE id = ?
                    """,
                    (now, now, ticket_id),
                )
                conn.execute(
                    """
                    INSERT INTO ticket_events (
                        ticket_id, event_time, event_type, role, evidence, obs_id
                    ) VALUES (?, ?, 'CLOSED', ?, ?, NULL)
                    """,
                    (
                        ticket_id,
                        now,
                        row["owner"],
                        f"Closed by operator token '{token_entry['name']}' after recovery confirmation",
                    ),
                )
                return jsonify({"ok": True, "ticket_id": ticket_id, "status": "CLOSED"}), 200
        except sqlite3.OperationalError as exc:
            if _is_busy_error(exc):
                return _busy_response()
            print(f"ERROR /api/tickets/close sqlite OperationalError: {exc}", file=sys.stderr)
            return jsonify({"ok": False, "error": "database_error"}), 500
        finally:
            conn.close()

    return app


def main() -> None:
    bind_host = os.environ.get("AIOPS_BIND_HOST", "127.0.0.1")
    port = int(os.environ.get("AIOPS_PORT", "5000"))
    app = create_app()
    app.run(host=bind_host, port=port, debug=False, use_reloader=False, threaded=True)


if __name__ == "__main__":
    main()
