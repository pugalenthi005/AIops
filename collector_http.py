from __future__ import annotations

import ipaddress
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from typing import Any
from urllib.parse import urlsplit

import db

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TOKENS_FILE = os.path.join(BASE_DIR, "config", "tokens.json")


def new_session_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def load_collector_config(
    token_name: str,
    device_id: str,
    tokens_file: str | None = None,
) -> dict[str, Any]:
    path = tokens_file or os.environ.get("AIOPS_TOKENS_FILE") or DEFAULT_TOKENS_FILE
    with open(path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)

    profiles = cfg.get("device_profiles") or {}
    if device_id not in profiles:
        raise ValueError(f"device_id '{device_id}' missing from device_profiles in {path}")

    token_value = os.environ.get("AIOPS_TOKEN")
    entry = None
    for candidate in cfg.get("tokens") or []:
        if candidate.get("name") == token_name:
            entry = candidate
            break
    if entry is None:
        raise ValueError(f"token entry '{token_name}' not found in {path}")

    allowed_devices = entry.get("devices") or []
    if "*" not in allowed_devices and device_id not in allowed_devices:
        raise ValueError(f"token entry '{token_name}' is not authorized for device '{device_id}'")

    if not token_value:
        token_value = entry.get("token")
    if not isinstance(token_value, str) or not token_value:
        raise ValueError(f"token value missing for '{token_name}'")

    sensor_targets = cfg.get("sensor_targets") or {}
    return {
        "device_id": device_id,
        "device_profile": profiles[device_id],
        "target_device_id": sensor_targets.get(device_id),
        "token": token_value,
    }


def build_opener(url: str) -> urllib.request.OpenerDirector:
    host = (urlsplit(url).hostname or "").lower()
    is_loopback = host == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
    if is_loopback:
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener()


def _parse_json_safe(raw: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except ValueError:
        return {"raw": raw[:200]}


def _retry_after_seconds(headers: Any, fallback: float) -> float:
    if headers is None:
        return fallback
    val = headers.get("Retry-After") or headers.get("retry-after")
    if val is None:
        return fallback
    try:
        return max(0.0, min(float(val), 5.0))
    except ValueError:
        return fallback


def post_sample(
    url: str,
    token: str,
    payload: dict[str, Any],
    timeout_s: float = db.COLLECTOR_HTTP_TIMEOUT_S,
    backoff_s: tuple[float, ...] = db.COLLECTOR_RETRY_BACKOFF_S,
    collected_mono: float | None = None,
) -> tuple[bool, int | None, dict[str, Any]]:
    """POST payload verifying HTTP 200 + JSON ok:true, using monotonic retry elapsed timing."""
    opener = build_opener(url)
    collected_at = float(payload["collected_at"])
    if collected_mono is None:
        base_delay_s = max(0.0, time.time() - collected_at)
        mono_origin = time.monotonic()
    else:
        base_delay_s = 0.0
        mono_origin = float(collected_mono)
    total_attempts = len(backoff_s) + 1
    last_status: int | None = None
    last_body: dict[str, Any] = {}

    for attempt in range(total_attempts):
        body = dict(payload)
        elapsed_s = base_delay_s + max(0.0, time.monotonic() - mono_origin)
        body["send_delay_s"] = round(max(0.0, elapsed_s), 3)
        data = json.dumps(body, allow_nan=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json", "X-Token": token},
            method="POST",
        )
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                parsed = _parse_json_safe(raw)
                is_ok = (resp.status == 200) and isinstance(parsed, dict) and (parsed.get("ok") is True)
                return is_ok, resp.status, parsed
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            last_status = exc.code
            last_body = _parse_json_safe(raw)
            if exc.code not in (429, 500, 502, 503, 504) or attempt >= total_attempts - 1:
                return False, last_status, last_body
            sleep_s = _retry_after_seconds(exc.headers, backoff_s[attempt])
            time.sleep(sleep_s)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_status = None
            last_body = {"error": f"{type(exc).__name__}: {exc}"}
            if attempt >= total_attempts - 1:
                return False, last_status, last_body
            time.sleep(backoff_s[attempt])

    return False, last_status, last_body
