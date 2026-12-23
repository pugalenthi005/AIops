"""Lightweight standalone OLS linear-trend predictor (preliminary baseline).

IEEE research note:
- Ordinary least squares (OLS) linear trend forecasting is implemented strictly
  as a preliminary predictive baseline.
- Do not claim predictive accuracy prior to labeled evaluation.
- Always keep dataset provenance explicit ("SYNTHETIC_FIXTURE", "REAL_WORLD",
  "MIXED", or "UNKNOWN"); provenance is never inferred from paths or device IDs.
- Prediction is read-only and decoupled from deterministic monitoring/ticketing.
"""
from __future__ import annotations

import argparse
import dataclasses
import importlib
import json
import math
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import quote

MODEL_ID = "ols_linear_v1_baseline"
MODEL_LABEL = "OLS linear trend (preliminary predictive baseline)"
CONFIDENCE_STATUS = "UNVALIDATED_PRELIMINARY_HEURISTIC"

VALID_DATASET_KINDS = ("SYNTHETIC_FIXTURE", "REAL_WORLD", "MIXED", "UNKNOWN")
DEFAULT_DATASET_KIND = "UNKNOWN"

SYSTEM_COLUMNS = (
    "id", "device_id", "source", "boot_id", "session_id",
    "collected_at", "received_at", "send_delay_s", "is_delayed",
    "cpu", "ram", "disk", "temp",
)
HARDWARE_COLUMNS = (
    "id", "device_id", "target_device_id", "source", "boot_id", "session_id",
    "collected_at", "received_at", "send_delay_s", "is_delayed",
    "sensor_ok", "surface",
)
FRESHNESS_FIELDS = (
    "max_sample_age_s",
    "heartbeat_timeout_s",
    "max_future_skew_s",
)


@dataclass(frozen=True)
class MetricSpec:
    metric_id: str
    label: str
    stream: str  # "system" or "hardware"
    column: str
    unit: str
    rate_unit: str
    valid_min: float
    valid_max: float
    min_slope_per_s: float  # Preliminary experimental default in `rate_unit`
    threshold_field: str


METRIC_SPECS: dict[str, MetricSpec] = {
    "cpu": MetricSpec(
        metric_id="cpu",
        label="CPU Utilization",
        stream="system",
        column="cpu",
        unit="%",
        rate_unit="%/s",
        valid_min=0.0,
        valid_max=100.0,
        min_slope_per_s=0.05,  # 3.0 %/min (preliminary experimental default)
        threshold_field="cpu_open_threshold",
    ),
    "ram": MetricSpec(
        metric_id="ram",
        label="RAM Utilization",
        stream="system",
        column="ram",
        unit="%",
        rate_unit="%/s",
        valid_min=0.0,
        valid_max=100.0,
        min_slope_per_s=0.02,  # 1.2 %/min (preliminary experimental default)
        threshold_field="ram_open_threshold",
    ),
    "disk": MetricSpec(
        metric_id="disk",
        label="Disk Utilization",
        stream="system",
        column="disk",
        unit="%",
        rate_unit="%/s",
        valid_min=0.0,
        valid_max=100.0,
        min_slope_per_s=0.005,  # 0.3 %/min (preliminary experimental default)
        threshold_field="disk_open_threshold",
    ),
    "cpu_temp": MetricSpec(
        metric_id="cpu_temp",
        label="CPU Temperature",
        stream="system",
        column="temp",
        unit="°C",
        rate_unit="°C/s",
        valid_min=-20.0,
        valid_max=130.0,
        min_slope_per_s=0.05,  # 3.0 °C/min (preliminary experimental default)
        threshold_field="cpu_temp_open_threshold",
    ),
    "surface_temp": MetricSpec(
        metric_id="surface_temp",
        label="ESP32 Surface Temp",
        stream="hardware",
        column="surface",
        unit="°C",
        rate_unit="°C/s",
        valid_min=-55.0,  # DS18B20 datasheet min; rejects -127.0 disconnect sentinel
        valid_max=125.0,  # DS18B20 datasheet max
        min_slope_per_s=0.02,  # 1.2 °C/min (preliminary experimental default)
        threshold_field="surface_temp_open_threshold",
    ),
}

METRIC_ORDER = ("cpu", "ram", "disk", "cpu_temp", "surface_temp")


@dataclass(frozen=True)
class PredictorConfig:
    min_samples: int = 5
    min_window_s: float = 20.0
    lookback_s: float = 120.0
    warning_horizon_s: float = 120.0
    # Preliminary experimental defaults — NOT validated predictive confidence:
    min_r2: float = 0.60
    max_rse_to_margin_ratio: float = 0.50
    min_slope_overrides: tuple[tuple[str, float], ...] = ()
    strict_runtime_thresholds: bool = False

    def __post_init__(self) -> None:
        if self.min_samples < 3:
            raise ValueError("min_samples must be >= 3 for OLS residual degrees of freedom (n - 2).")
        if self.min_window_s <= 0.0:
            raise ValueError("min_window_s must be > 0.")
        if self.lookback_s < self.min_window_s:
            raise ValueError("lookback_s must be >= min_window_s.")
        if self.warning_horizon_s <= 0.0:
            raise ValueError("warning_horizon_s must be > 0.")
        if not (0.0 <= self.min_r2 <= 1.0):
            raise ValueError("min_r2 must be within [0.0, 1.0].")
        if self.max_rse_to_margin_ratio <= 0.0:
            raise ValueError("max_rse_to_margin_ratio must be > 0.")
        for mid, val in self.min_slope_overrides:
            if mid not in METRIC_SPECS:
                raise ValueError(f"Unknown metric_id in min_slope_overrides: {mid!r}")
            if not _is_finite(val) or val <= 0.0:
                raise ValueError(f"Slope floor for {mid!r} must be finite and > 0, got {val!r}")

    def min_slope_for(self, metric_id: str) -> float:
        overrides = dict(self.min_slope_overrides)
        return float(overrides.get(metric_id, METRIC_SPECS[metric_id].min_slope_per_s))


@dataclass(frozen=True)
class EffectiveThresholds:
    values: dict[str, float]
    field_names: dict[str, str]
    max_sample_age_s: float
    heartbeat_timeout_s: float
    max_future_skew_s: float
    source: str
    explicitly_supplied: bool
    runtime_verified: bool
    verification_status: str
    warning: str | None
    raw_eval_config: Any = None


@dataclass(frozen=True)
class Observation:
    device_id: str
    source: str
    boot_id: str
    session_id: str
    collected_at: float | None
    received_at: float | None
    send_delay_s: float | None
    is_delayed: int
    value: float | None
    sensor_ok: int | None = None
    target_device_id: str | None = None
    row_id: int = 0
    dataset_kind: str | None = None


def _is_finite(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _finite_or_none(val: float | None, ndigits: int = 4) -> float | None:
    if val is None or not _is_finite(val):
        return None
    return round(float(val), ndigits)


def _ts_or_neg_inf(val: float | None) -> float:
    return float(val) if _is_finite(val) else float("-inf")


def _to_float_or_none(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        out = float(val)
    except (TypeError, ValueError):
        return None
    return out if math.isfinite(out) else None


def _to_int_flag(val: Any, default: int = 0) -> int:
    if val is None or isinstance(val, bool):
        return int(val) if isinstance(val, bool) else default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def validate_dataset_kind(dataset_kind: str | None) -> str:
    """Explicitly validate dataset provenance; never infer REAL_WORLD."""
    if dataset_kind is None:
        return DEFAULT_DATASET_KIND
    if not isinstance(dataset_kind, str):
        raise ValueError(f"dataset_kind must be a string, got {type(dataset_kind).__name__}")
    norm = dataset_kind.strip().upper()
    if norm not in VALID_DATASET_KINDS:
        raise ValueError(
            f"Invalid dataset_kind {dataset_kind!r}; allowed: {', '.join(VALID_DATASET_KINDS)}"
        )
    return norm


def _load_evaluator() -> Any:
    return importlib.import_module("evaluator")


def load_effective_thresholds(
    eval_config: Any | None = None,
    eval_config_json: str | Path | Mapping[str, Any] | None = None,
    config_source: str | None = None,
) -> EffectiveThresholds:
    """Resolve evaluator thresholds while separating explicit supply from runtime verification.

    - Passing `eval_config` or complete `eval_config_json` records `explicitly_supplied=True`
      and applies those values, while keeping `runtime_verified=False` because caller-supplied
      config does not independently verify a running evaluator process.
    - Unknown keys in `eval_config_json` raise `ValueError`.
    - Without explicit config, `evaluator.EvalConfig()` class defaults are loaded with
      `explicitly_supplied=False` and `runtime_verified=False`.
    """
    if eval_config is not None and eval_config_json is not None:
        raise ValueError("Provide either eval_config or eval_config_json, not both.")

    ev_mod = _load_evaluator()
    base_cls = ev_mod.EvalConfig
    if not dataclasses.is_dataclass(base_cls):
        raise RuntimeError("evaluator.EvalConfig must be a dataclass.")
    valid_fields = {f.name for f in dataclasses.fields(base_cls)}
    required_fields = {s.threshold_field for s in METRIC_SPECS.values()} | set(FRESHNESS_FIELDS)
    missing_from_cls = sorted(required_fields - valid_fields)
    if missing_from_cls:
        raise RuntimeError(f"evaluator.EvalConfig missing expected fields: {missing_from_cls}")

    if eval_config is not None:
        if not dataclasses.is_dataclass(eval_config):
            raise ValueError("eval_config must be a dataclass matching evaluator.EvalConfig.")
        cfg_fields = {f.name for f in dataclasses.fields(eval_config)}
        missing = sorted(required_fields - cfg_fields)
        if missing:
            raise ValueError(f"eval_config missing required fields: {missing}")
        raw_cfg = eval_config
        source = config_source or "explicit_eval_config"
        explicitly_supplied = True
        runtime_verified = False
        verification_status = "UNVERIFIED_EXPLICIT_CONFIG"
        warning = (
            "Caller explicitly supplied EvalConfig values; this is not independent "
            "verification of a running evaluator process configuration."
        )
    elif eval_config_json is not None:
        if isinstance(eval_config_json, Mapping):
            overrides = dict(eval_config_json)
        else:
            overrides = json.loads(Path(eval_config_json).read_text(encoding="utf-8"))
            if not isinstance(overrides, dict):
                raise ValueError("eval_config_json must contain a JSON object.")
        unknown = sorted(set(overrides) - valid_fields)
        if unknown:
            raise ValueError(f"Unknown evaluator.EvalConfig keys in eval_config_json: {unknown}")
        raw_cfg = dataclasses.replace(base_cls(), **overrides)
        missing_in_json = sorted(required_fields - set(overrides))
        runtime_verified = False
        if missing_in_json:
            source = config_source or "explicit_eval_config_json_partial"
            explicitly_supplied = False
            verification_status = "UNVERIFIED_PARTIAL_CONFIG"
            warning = (
                "Partial eval_config_json provided; missing fields fell back to EvalConfig "
                f"class defaults: {missing_in_json}. Not independently verified against a "
                "running evaluator process."
            )
        else:
            source = config_source or "explicit_eval_config_json"
            explicitly_supplied = True
            verification_status = "UNVERIFIED_EXPLICIT_CONFIG"
            warning = (
                "Caller explicitly supplied EvalConfig JSON values; this is not independent "
                "verification of a running evaluator process configuration."
            )
    else:
        raw_cfg = base_cls()
        source = config_source or "evaluator_defaults_unverified"
        explicitly_supplied = False
        runtime_verified = False
        verification_status = "UNVERIFIED_CLASS_DEFAULTS"
        warning = (
            "Loaded evaluator.EvalConfig class defaults; runtime CLI/env overrides of a "
            "running evaluator process are not independently verified."
        )

    values = {mid: float(getattr(raw_cfg, spec.threshold_field)) for mid, spec in METRIC_SPECS.items()}
    field_names = {mid: spec.threshold_field for mid, spec in METRIC_SPECS.items()}
    for mid, v in values.items():
        if not _is_finite(v):
            raise ValueError(f"Threshold for {mid!r} is not finite: {v!r}")

    return EffectiveThresholds(
        values=values,
        field_names=field_names,
        max_sample_age_s=float(getattr(raw_cfg, "max_sample_age_s")),
        heartbeat_timeout_s=float(getattr(raw_cfg, "heartbeat_timeout_s")),
        max_future_skew_s=float(getattr(raw_cfg, "max_future_skew_s")),
        source=source,
        explicitly_supplied=explicitly_supplied,
        runtime_verified=runtime_verified,
        verification_status=verification_status,
        warning=warning,
        raw_eval_config=raw_cfg,
    )


def _check_sample_fresh(
    obs: Observation,
    now_ts: float,
    eff: EffectiveThresholds,
) -> tuple[bool, str]:
    if not _is_finite(obs.received_at):
        return False, "invalid_received_at"
    if not _is_finite(obs.collected_at):
        return False, "invalid_collected_at"
    if obs.is_delayed != 0:
        return False, "delayed_sample"
    if float(obs.collected_at) - now_ts > eff.max_future_skew_s:
        return False, "future_skew_collected_at"
    if float(obs.received_at) - now_ts > eff.max_future_skew_s:
        return False, "future_skew_received_at"
    if now_ts - float(obs.collected_at) > eff.max_sample_age_s:
        return False, "stale_collected_at"
    send_delay = 0.0 if obs.send_delay_s is None else obs.send_delay_s
    if not _is_finite(send_delay):
        return False, "invalid_send_delay"

    if eff.raw_eval_config is not None:
        ev_mod = _load_evaluator()
        if hasattr(ev_mod, "is_sample_fresh"):
            res = ev_mod.is_sample_fresh(
                float(obs.received_at),
                float(send_delay),
                int(obs.is_delayed),
                float(now_ts),
                eff.raw_eval_config,
            )
            # evaluator.is_sample_fresh returns (is_fresh, estimated_sample_age_s, estimated_sample_ts).
            if isinstance(res, tuple):
                ok = bool(res[0])
                if ok:
                    return True, "ok"
                est_age = _to_float_or_none(res[1]) if len(res) >= 2 else None
                if est_age is not None:
                    return False, f"evaluator_stale_age_{est_age:.2f}s"
                return False, "evaluator_stale"
            return bool(res), "ok" if res else "evaluator_stale"

    if now_ts - float(obs.received_at) > eff.max_sample_age_s:
        return False, "stale_received_at"
    return True, "ok"


def _series_key(obs: Observation, stream: str) -> tuple[Any, ...]:
    if stream == "hardware":
        return (obs.device_id, obs.target_device_id, obs.source, obs.boot_id, obs.session_id)
    return (obs.device_id, obs.source, obs.boot_id, obs.session_id)


def _is_valid_value(val: float | None, spec: MetricSpec) -> bool:
    return _is_finite(val) and spec.valid_min <= float(val) <= spec.valid_max


def _base_result(
    spec: MetricSpec,
    threshold: float,
    eff: EffectiveThresholds,
    cfg: PredictorConfig,
    now_ts: float,
    dataset_kind: str,
    device_id: str | None,
) -> dict[str, Any]:
    return {
        "metric_id": spec.metric_id,
        "label": spec.label,
        "stream": spec.stream,
        "device_id": device_id,
        "model_id": MODEL_ID,
        "model_label": MODEL_LABEL,
        "confidence_status": CONFIDENCE_STATUS,
        "dataset_kind": dataset_kind,
        "unit": spec.unit,
        "rate_unit": spec.rate_unit,
        "eta_unit": "s",
        "threshold": _finite_or_none(threshold, 4),
        "threshold_field": eff.field_names[spec.metric_id],
        "threshold_source": eff.source,
        "threshold_explicitly_supplied": eff.explicitly_supplied,
        "threshold_runtime_verified": eff.runtime_verified,
        "threshold_verification_status": eff.verification_status,
        "threshold_warning": eff.warning,
        "status": "NO_DATA",
        "warning": False,
        "suppression_reason": None,
        "latest_value": None,
        "latest_sample_ts": None,
        "eta_reference_ts": _finite_or_none(now_ts, 4),
        "eta_s": None,
        "predicted_crossing_ts": None,
        "eta_formula": "(threshold - y_hat_at_eta_ref) / slope",
        "y_hat_at_eta_ref": None,
        "slope": None,
        "intercept_at_latest": None,
        "r2": None,
        "rse": None,
        "rse_to_margin": None,
        "min_slope_per_s": cfg.min_slope_for(spec.metric_id),
        "heuristic_gates": {
            "status": "preliminary_experimental_default_unvalidated",
            "min_r2": cfg.min_r2,
            "r2_passed": None,
            "max_rse_to_margin_ratio": cfg.max_rse_to_margin_ratio,
            "noise_guard_passed": None,
            "warning_horizon_s": cfg.warning_horizon_s,
            "min_samples": cfg.min_samples,
            "min_window_s": cfg.min_window_s,
            "lookback_s": cfg.lookback_s,
        },
        "series_key": None,
        "sample_count": 0,
        "window_span_s": 0.0,
        "excluded_other_series": 0,
        "rejected_historical_count": 0,
        "duplicate_timestamps_resolved": 0,
    }


def forecast_metric(
    observations: Sequence[Observation],
    metric_id: str,
    now_ts: float,
    eff: EffectiveThresholds,
    cfg: PredictorConfig | None = None,
    dataset_kind: str | None = None,
    device_id: str | None = None,
) -> dict[str, Any]:
    """Forecast threshold-crossing ETA using OLS baseline on a single metric/device."""
    if metric_id not in METRIC_SPECS:
        raise ValueError(f"Unknown metric_id {metric_id!r}; expected one of {METRIC_ORDER}")
    if not _is_finite(now_ts):
        raise ValueError(f"now_ts must be finite, got {now_ts!r}")

    cfg = cfg or PredictorConfig()
    ds_kind = validate_dataset_kind(dataset_kind)
    spec = METRIC_SPECS[metric_id]
    threshold = eff.values[metric_id]
    out = _base_result(spec, threshold, eff, cfg, float(now_ts), ds_kind, device_id)

    if cfg.strict_runtime_thresholds and not eff.runtime_verified:
        out["status"] = "CONFIG_UNVERIFIED"
        out["suppression_reason"] = "unverified_evaluator_runtime_thresholds"
        return out

    scoped: list[Observation] = []
    for obs in observations:
        if device_id is not None:
            owner = obs.target_device_id if spec.stream == "hardware" else obs.device_id
            if owner != device_id:
                continue
        scoped.append(obs)

    if not scoped:
        out["status"] = "NO_DATA"
        out["suppression_reason"] = "no_observations"
        return out

    # Pick the raw head observation WITHOUT filtering out invalid/stale/disconnected rows.
    # Also catch a non-delayed newer arrival whose collected_at is missing/corrupted.
    latest_by_collected = max(
        scoped,
        key=lambda o: (_ts_or_neg_inf(o.collected_at), _ts_or_neg_inf(o.received_at), o.row_id),
    )
    latest_by_received = max(
        scoped,
        key=lambda o: (_ts_or_neg_inf(o.received_at), o.row_id),
    )
    if (
        latest_by_received.is_delayed == 0
        and not _is_finite(latest_by_received.collected_at)
        and _ts_or_neg_inf(latest_by_received.received_at)
        >= _ts_or_neg_inf(latest_by_collected.received_at)
    ):
        latest = latest_by_received
    else:
        latest = latest_by_collected

    active_key = _series_key(latest, spec.stream)
    out["series_key"] = {
        "device_id": latest.device_id,
        "target_device_id": latest.target_device_id if spec.stream == "hardware" else None,
        "source": latest.source,
        "boot_id": latest.boot_id,
        "session_id": latest.session_id,
    }
    out["latest_sample_ts"] = _finite_or_none(latest.collected_at, 4)

    # Strict head-sample gating: do NOT fall back to older healthy observations.
    if latest.is_delayed != 0:
        out["status"] = "STALE_DATA"
        out["suppression_reason"] = "latest_sample_delayed"
        return out

    fresh_ok, fresh_reason = _check_sample_fresh(latest, float(now_ts), eff)
    if not fresh_ok:
        out["status"] = "STALE_DATA"
        out["suppression_reason"] = fresh_reason
        return out

    if spec.stream == "hardware" and latest.sensor_ok != 1:
        out["status"] = "SENSOR_DISCONNECTED"
        out["suppression_reason"] = "latest_sensor_not_ok"
        return out

    if not _is_valid_value(latest.value, spec):
        out["status"] = "INVALID_LATEST_SAMPLE"
        out["suppression_reason"] = "latest_value_invalid_or_out_of_range"
        return out

    latest_val = float(latest.value)
    latest_ts = float(latest.collected_at)
    out["latest_value"] = _finite_or_none(latest_val, 4)

    same_series: list[Observation] = []
    excluded_other = 0
    for obs in scoped:
        if _series_key(obs, spec.stream) == active_key:
            same_series.append(obs)
        else:
            excluded_other += 1
    out["excluded_other_series"] = excluded_other

    window_start = latest_ts - cfg.lookback_s
    rejected_hist = 0
    by_ts: dict[float, Observation] = {}
    dup_count = 0

    for obs in same_series:
        if not _is_finite(obs.collected_at):
            rejected_hist += 1
            continue
        ts = float(obs.collected_at)
        if ts < window_start or ts > latest_ts:
            continue
        if obs.is_delayed != 0:
            rejected_hist += 1
            continue
        if not _is_finite(obs.received_at):
            rejected_hist += 1
            continue
        if float(obs.received_at) - now_ts > eff.max_future_skew_s:
            rejected_hist += 1
            continue
        if ts - now_ts > eff.max_future_skew_s:
            rejected_hist += 1
            continue
        if spec.stream == "hardware" and obs.sensor_ok != 1:
            rejected_hist += 1
            continue
        if not _is_valid_value(obs.value, spec):
            rejected_hist += 1
            continue

        prev = by_ts.get(ts)
        if prev is None:
            by_ts[ts] = obs
        else:
            dup_count += 1
            if (_ts_or_neg_inf(obs.received_at), obs.row_id) >= (
                _ts_or_neg_inf(prev.received_at),
                prev.row_id,
            ):
                by_ts[ts] = obs

    series = [by_ts[t] for t in sorted(by_ts)]
    out["rejected_historical_count"] = rejected_hist
    out["duplicate_timestamps_resolved"] = dup_count
    out["sample_count"] = len(series)
    span_s = float(series[-1].collected_at) - float(series[0].collected_at) if len(series) >= 2 else 0.0
    out["window_span_s"] = round(span_s, 4)

    if latest_val >= threshold:
        out["status"] = "ALREADY_EXCEEDED"
        out["suppression_reason"] = "threshold_already_exceeded"
        out["warning"] = False
        return out

    if len(series) < cfg.min_samples:
        out["status"] = "INSUFFICIENT_DATA"
        out["suppression_reason"] = f"need_at_least_{cfg.min_samples}_distinct_samples"
        return out

    if span_s < cfg.min_window_s:
        out["status"] = "INSUFFICIENT_DATA"
        out["suppression_reason"] = f"window_span_below_{cfg.min_window_s}s"
        return out

    t_last = float(series[-1].collected_at)
    us = [float(o.collected_at) - t_last for o in series]
    ys = [float(o.value) for o in series]
    n = len(us)

    u_mean = sum(us) / n
    y_mean = sum(ys) / n
    s_uu = sum((u - u_mean) ** 2 for u in us)
    if s_uu <= 0.0:
        out["status"] = "INSUFFICIENT_DATA"
        out["suppression_reason"] = "zero_time_variance"
        return out

    s_uy = sum((u - u_mean) * (y - y_mean) for u, y in zip(us, ys))
    s_yy = sum((y - y_mean) ** 2 for y in ys)
    slope = s_uy / s_uu
    intercept_at_last = y_mean - slope * u_mean
    sse = sum((y - (intercept_at_last + slope * u)) ** 2 for u, y in zip(us, ys))
    r2 = None if s_yy <= 0.0 else max(0.0, min(1.0, 1.0 - (sse / s_yy)))
    rse = math.sqrt(max(0.0, sse) / (n - 2))

    y_hat_at_eta_ref = intercept_at_last + slope * (float(now_ts) - t_last)
    out["slope"] = _finite_or_none(slope, 6)
    out["intercept_at_latest"] = _finite_or_none(intercept_at_last, 4)
    out["y_hat_at_eta_ref"] = _finite_or_none(y_hat_at_eta_ref, 4)
    out["r2"] = _finite_or_none(r2, 4)
    out["rse"] = _finite_or_none(rse, 4)

    min_slope = cfg.min_slope_for(metric_id)
    if slope < min_slope:
        out["status"] = "STABLE_OR_FALLING"
        return out

    eta_s = (threshold - y_hat_at_eta_ref) / slope
    predicted_crossing_ts = float(now_ts) + eta_s
    out["eta_s"] = _finite_or_none(eta_s, 2)
    out["predicted_crossing_ts"] = _finite_or_none(predicted_crossing_ts, 4)

    if eta_s <= 0.0:
        out["status"] = "NON_POSITIVE_ETA"
        out["suppression_reason"] = "projected_line_already_at_or_above_threshold"
        out["warning"] = False
        return out

    margin = threshold - y_hat_at_eta_ref
    rse_to_margin = rse / margin
    out["rse_to_margin"] = _finite_or_none(rse_to_margin, 4)

    r2_passed = r2 is not None and r2 >= cfg.min_r2
    noise_passed = rse_to_margin <= cfg.max_rse_to_margin_ratio
    out["heuristic_gates"]["r2_passed"] = r2_passed
    out["heuristic_gates"]["noise_guard_passed"] = noise_passed

    if not (r2_passed and noise_passed):
        out["status"] = "LOW_CONFIDENCE_NOISE"
        out["suppression_reason"] = (
            "preliminary_r2_below_threshold"
            if not r2_passed
            else "preliminary_rse_to_margin_exceeded"
        )
        return out

    if eta_s > cfg.warning_horizon_s:
        out["status"] = "OUT_OF_HORIZON"
        return out

    out["status"] = "WARNING"
    out["warning"] = True
    return out


def _open_readonly_conn(db_path: str | Path) -> sqlite3.Connection:
    p = Path(db_path).resolve()
    conn = sqlite3.connect(f"file:{quote(str(p))}?mode=ro", uri=True, timeout=3.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    return conn


def _fetch_stream_rows(
    conn: sqlite3.Connection,
    stream: str,
    device_id: str,
    limit: int = 250,
) -> list[sqlite3.Row]:
    if stream == "system":
        cols = ", ".join(SYSTEM_COLUMNS)
        q1 = conn.execute(
            f"SELECT {cols} FROM telemetry WHERE device_id = ? "
            "ORDER BY collected_at DESC, received_at DESC, id DESC LIMIT ?",
            (device_id, limit),
        ).fetchall()
        q2 = conn.execute(
            f"SELECT {cols} FROM telemetry WHERE device_id = ? "
            "ORDER BY received_at DESC, id DESC LIMIT 10",
            (device_id,),
        ).fetchall()
    else:
        cols = ", ".join(HARDWARE_COLUMNS)
        q1 = conn.execute(
            f"SELECT {cols} FROM hardware_telemetry WHERE target_device_id = ? "
            "ORDER BY collected_at DESC, received_at DESC, id DESC LIMIT ?",
            (device_id, limit),
        ).fetchall()
        q2 = conn.execute(
            f"SELECT {cols} FROM hardware_telemetry WHERE target_device_id = ? "
            "ORDER BY received_at DESC, id DESC LIMIT 10",
            (device_id,),
        ).fetchall()

    dedup: dict[int, sqlite3.Row] = {}
    for row in (*q1, *q2):
        dedup[int(row["id"])] = row
    return list(dedup.values())


def _rows_to_observations(rows: Sequence[sqlite3.Row], spec: MetricSpec) -> list[Observation]:
    obs_list: list[Observation] = []
    for r in rows:
        obs_list.append(
            Observation(
                device_id=str(r["device_id"] or ""),
                target_device_id=str(r["target_device_id"] or "") if spec.stream == "hardware" else None,
                source=str(r["source"] or ""),
                boot_id=str(r["boot_id"] or ""),
                session_id=str(r["session_id"] or ""),
                collected_at=_to_float_or_none(r["collected_at"]),
                received_at=_to_float_or_none(r["received_at"]),
                send_delay_s=_to_float_or_none(r["send_delay_s"]),
                is_delayed=_to_int_flag(r["is_delayed"], default=1),
                value=_to_float_or_none(r[spec.column]),
                sensor_ok=_to_int_flag(r["sensor_ok"], default=0) if spec.stream == "hardware" else None,
                row_id=int(r["id"]),
            )
        )
    return obs_list


def forecast_device_from_db(
    db_path: str | Path,
    device_id: str,
    now_ts: float | None = None,
    eval_config: Any | None = None,
    eval_config_json: str | Path | Mapping[str, Any] | None = None,
    cfg: PredictorConfig | None = None,
    dataset_kind: str | None = None,
    row_limit: int = 250,
) -> dict[str, Any]:
    """Read-only per-device OLS forecasts for all five monitored metrics."""
    ts = float(time.time() if now_ts is None else now_ts)
    ds_kind = validate_dataset_kind(dataset_kind)
    cfg = cfg or PredictorConfig()
    eff = load_effective_thresholds(eval_config=eval_config, eval_config_json=eval_config_json)

    conn = _open_readonly_conn(db_path)
    try:
        sys_rows = _fetch_stream_rows(conn, "system", device_id, limit=row_limit)
        hw_rows = _fetch_stream_rows(conn, "hardware", device_id, limit=row_limit)
    finally:
        conn.close()

    metrics: dict[str, dict[str, Any]] = {}
    for mid in METRIC_ORDER:
        spec = METRIC_SPECS[mid]
        rows = sys_rows if spec.stream == "system" else hw_rows
        obs = _rows_to_observations(rows, spec)
        metrics[mid] = forecast_metric(
            obs,
            metric_id=mid,
            now_ts=ts,
            eff=eff,
            cfg=cfg,
            dataset_kind=ds_kind,
            device_id=device_id,
        )

    warnings_active = [mid for mid in METRIC_ORDER if metrics[mid]["warning"]]
    return {
        "available": True,
        "error": None,
        "model_id": MODEL_ID,
        "model_label": MODEL_LABEL,
        "confidence_status": CONFIDENCE_STATUS,
        "dataset_kind": ds_kind,
        "device_id": device_id,
        "generated_at": _finite_or_none(ts, 4),
        "thresholds": {
            "source": eff.source,
            "explicitly_supplied": eff.explicitly_supplied,
            "runtime_verified": eff.runtime_verified,
            "verification_status": eff.verification_status,
            "warning": eff.warning,
            "values": {k: _finite_or_none(v, 4) for k, v in eff.values.items()},
            "max_sample_age_s": eff.max_sample_age_s,
            "heartbeat_timeout_s": eff.heartbeat_timeout_s,
            "max_future_skew_s": eff.max_future_skew_s,
        },
        "preliminary_defaults": {
            "note": "Preliminary experimental defaults; not validated predictive confidence.",
            "min_samples": cfg.min_samples,
            "min_window_s": cfg.min_window_s,
            "lookback_s": cfg.lookback_s,
            "warning_horizon_s": cfg.warning_horizon_s,
            "min_r2": cfg.min_r2,
            "max_rse_to_margin_ratio": cfg.max_rse_to_margin_ratio,
            "min_slope_per_s_by_metric": {
                mid: {"value": cfg.min_slope_for(mid), "unit": METRIC_SPECS[mid].rate_unit}
                for mid in METRIC_ORDER
            },
        },
        "active_warnings": warnings_active,
        "active_warnings_count": len(warnings_active),
        "metrics": metrics,
    }


def safe_forecast_device_from_db(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Fail-isolated wrapper so prediction failures never disrupt monitoring."""
    try:
        return forecast_device_from_db(*args, **kwargs)
    except Exception as exc:
        return {
            "available": False,
            "error": f"{type(exc).__name__}: {exc}",
            "model_id": MODEL_ID,
            "model_label": MODEL_LABEL,
            "confidence_status": CONFIDENCE_STATUS,
            "dataset_kind": DEFAULT_DATASET_KIND,
            "device_id": kwargs.get("device_id"),
            "active_warnings": [],
            "active_warnings_count": 0,
            "metrics": {},
        }


def _median(vals: Sequence[float]) -> float | None:
    if not vals:
        return None
    s = sorted(vals)
    mid = len(s) // 2
    if len(s) % 2 == 1:
        return s[mid]
    return (s[mid - 1] + s[mid]) / 2.0


def _max_step_gap(start_ts: float, timestamps: Sequence[float]) -> float:
    if not timestamps:
        return float("inf")
    prev = start_ts
    max_gap = 0.0
    for ts in timestamps:
        gap = ts - prev
        if gap > max_gap:
            max_gap = gap
        prev = ts
    return max_gap


def evaluate_retrospective_series(
    observations: Sequence[Observation],
    metric_id: str,
    eval_timestamps: Sequence[float],
    eff: EffectiveThresholds,
    cfg: PredictorConfig | None = None,
    dataset_kind: str | None = None,
    device_id: str | None = None,
    eval_window_s: float | None = None,
    max_gap_s: float | None = None,
) -> dict[str, Any]:
    """Strictly causal retrospective evaluation with explicit ground-truth windows.

    At each cutoff `t_eval`, only observations with `received_at <= t_eval` (and
    `collected_at <= t_eval` when finite) are exposed to `forecast_metric`.
    Corrupted observations with `collected_at=None` and `received_at <= t_eval` are
    retained in the causal slice so they still suppress prediction.
    Incomplete observation coverage (gaps exceeding `max_gap_s`, defaulting to
    `eff.max_sample_age_s`) inside the horizon is right/interval-censored.
    """
    cfg = cfg or PredictorConfig()
    ds_kind = validate_dataset_kind(dataset_kind)
    spec = METRIC_SPECS[metric_id]
    threshold = eff.values[metric_id]
    win_s = float(cfg.warning_horizon_s if eval_window_s is None else eval_window_s)
    if not _is_finite(win_s) or win_s <= 0.0:
        raise ValueError("eval_window_s must be finite and > 0.")
    gap_limit_s = float(eff.max_sample_age_s if max_gap_s is None else max_gap_s)
    if not _is_finite(gap_limit_s) or gap_limit_s <= 0.0:
        raise ValueError("max_gap_s must be finite and > 0.")

    tagged_kinds = {
        validate_dataset_kind(o.dataset_kind)
        for o in observations
        if o.dataset_kind is not None
    }
    if ds_kind != "MIXED" and len(tagged_kinds) > 1:
        raise ValueError(
            f"Mixed observation dataset_kind tags {sorted(tagged_kinds)}; keep synthetic and real-world separate."
        )
    if ds_kind in ("SYNTHETIC_FIXTURE", "REAL_WORLD") and tagged_kinds and tagged_kinds != {ds_kind}:
        raise ValueError(
            f"Observation dataset_kind {sorted(tagged_kinds)} conflicts with declared {ds_kind!r}."
        )

    tp = fp = tn = fn = 0
    already_exceeded_count = 0
    censored_count = 0
    suppressed_count = 0
    eta_errors: list[float] = []
    tp_lead_times: list[float] = []
    records: list[dict[str, Any]] = []

    for t_eval_raw in sorted(eval_timestamps):
        t_eval = float(t_eval_raw)
        visible = [
            o for o in observations
            if _is_finite(o.received_at)
            and float(o.received_at) <= t_eval
            and (not _is_finite(o.collected_at) or float(o.collected_at) <= t_eval)
        ]
        fc = forecast_metric(
            visible,
            metric_id=metric_id,
            now_ts=t_eval,
            eff=eff,
            cfg=cfg,
            dataset_kind=ds_kind,
            device_id=device_id,
        )

        rec: dict[str, Any] = {
            "eval_ts": _finite_or_none(t_eval, 4),
            "status": fc["status"],
            "warning": fc["warning"],
            "latest_sample_ts": fc["latest_sample_ts"],
            "eta_reference_ts": fc["eta_reference_ts"],
            "eta_formula": fc["eta_formula"],
            "eta_s": fc["eta_s"],
            "predicted_crossing_ts": fc["predicted_crossing_ts"],
            "ground_truth": None,
            "censor_reason": None,
            "window_max_gap_s": None,
            "actual_crossing_ts": None,
            "actual_time_to_cross_s": None,
            "eta_error_s": None,
        }

        sk = fc["series_key"]
        if sk is None or fc["status"] in (
            "NO_DATA",
            "STALE_DATA",
            "SENSOR_DISCONNECTED",
            "INVALID_LATEST_SAMPLE",
            "CONFIG_UNVERIFIED",
        ):
            rec["ground_truth"] = "SUPPRESSED_NO_VALID_HEAD"
            suppressed_count += 1
            records.append(rec)
            continue

        if fc["status"] == "ALREADY_EXCEEDED":
            rec["ground_truth"] = "EXCLUDED_ALREADY_EXCEEDED"
            already_exceeded_count += 1
            records.append(rec)
            continue

        active_tuple = (
            (sk["device_id"], sk["target_device_id"], sk["source"], sk["boot_id"], sk["session_id"])
            if spec.stream == "hardware"
            else (sk["device_id"], sk["source"], sk["boot_id"], sk["session_id"])
        )
        same_series_valid = sorted(
            [
                o for o in observations
                if _series_key(o, spec.stream) == active_tuple
                and _is_finite(o.collected_at)
                and o.is_delayed == 0
                and (spec.stream != "hardware" or o.sensor_ok == 1)
                and _is_valid_value(o.value, spec)
            ],
            key=lambda o: float(o.collected_at),
        )
        coverage_start = float(fc["latest_sample_ts"])
        window_end = t_eval + win_s
        trace_end_ts = max(float(o.collected_at) for o in same_series_valid)
        future_after_head = [
            o for o in same_series_valid if float(o.collected_at) > coverage_start
        ]
        future_in_window = [
            o for o in same_series_valid
            if t_eval < float(o.collected_at) <= window_end
        ]
        crossings = [o for o in future_in_window if float(o.value) >= threshold]

        if crossings:
            actual_cross_ts = float(crossings[0].collected_at)
            pre_cross_ts = [
                float(o.collected_at)
                for o in future_after_head
                if float(o.collected_at) <= actual_cross_ts
            ]
            pre_cross_gap = _max_step_gap(coverage_start, pre_cross_ts)
            rec["window_max_gap_s"] = _finite_or_none(pre_cross_gap, 4)
            if pre_cross_gap > gap_limit_s:
                rec["ground_truth"] = "CENSORED_INCOMPLETE_WINDOW"
                rec["censor_reason"] = "gap_before_observed_crossing"
                censored_count += 1
            else:
                actual_ttc = actual_cross_ts - t_eval
                rec["ground_truth"] = "CROSSING_OBSERVED"
                rec["actual_crossing_ts"] = _finite_or_none(actual_cross_ts, 4)
                rec["actual_time_to_cross_s"] = _finite_or_none(actual_ttc, 4)
                if fc["eta_s"] is not None:
                    err = float(fc["eta_s"]) - actual_ttc
                    eta_errors.append(err)
                    rec["eta_error_s"] = _finite_or_none(err, 4)
                if fc["warning"]:
                    tp += 1
                    tp_lead_times.append(actual_ttc)
                else:
                    fn += 1
        elif trace_end_ts < window_end:
            rec["ground_truth"] = "CENSORED_INCOMPLETE_WINDOW"
            rec["censor_reason"] = "trace_ended_before_window_end"
            censored_count += 1
        else:
            bracket_ts: list[float] = []
            for o in future_after_head:
                ts_o = float(o.collected_at)
                bracket_ts.append(ts_o)
                if ts_o >= window_end:
                    break
            win_max_gap = _max_step_gap(coverage_start, bracket_ts)
            rec["window_max_gap_s"] = _finite_or_none(win_max_gap, 4)
            if not bracket_ts or win_max_gap > gap_limit_s:
                rec["ground_truth"] = "CENSORED_INCOMPLETE_WINDOW"
                rec["censor_reason"] = "observation_gap_in_horizon"
                censored_count += 1
            else:
                rec["ground_truth"] = "NO_CROSSING_OBSERVED"
                if fc["warning"]:
                    fp += 1
                else:
                    tn += 1

        records.append(rec)

    def _ratio(num: int, den: int) -> float | None:
        return round(num / den, 4) if den > 0 else None

    eta_mae = round(sum(abs(e) for e in eta_errors) / len(eta_errors), 4) if eta_errors else None
    eta_rmse = round(math.sqrt(sum(e * e for e in eta_errors) / len(eta_errors)), 4) if eta_errors else None
    eta_bias = round(sum(eta_errors) / len(eta_errors), 4) if eta_errors else None

    lead_stats = None
    if tp_lead_times:
        lead_stats = {
            "count": len(tp_lead_times),
            "min_s": round(min(tp_lead_times), 4),
            "median_s": round(_median(tp_lead_times) or 0.0, 4),
            "mean_s": round(sum(tp_lead_times) / len(tp_lead_times), 4),
            "max_s": round(max(tp_lead_times), 4),
        }

    return {
        "model_id": MODEL_ID,
        "model_label": MODEL_LABEL,
        "confidence_status": CONFIDENCE_STATUS,
        "dataset_kind": ds_kind,
        "metric_id": metric_id,
        "accuracy_claim": "NOT_CLAIMED_PRELIMINARY_BASELINE_ONLY",
        "evaluation_definition": {
            "causal_rule": "received_at <= eval_ts and (collected_at is None or collected_at <= eval_ts)",
            "eval_window_s": win_s,
            "warning_horizon_s": cfg.warning_horizon_s,
            "ground_truth_crossing": (
                "First valid, non-delayed, connected observation in same active series "
                "with eval_ts < collected_at <= eval_ts + eval_window_s and value >= threshold."
            ),
            "max_gap_s": gap_limit_s,
            "censoring_rule": (
                "No-crossing cutoffs are censored if trace_end_ts < eval_ts + eval_window_s "
                "or any valid-observation gap from latest_sample_ts through the first sample "
                ">= eval_ts + eval_window_s exceeds max_gap_s. Crossing cutoffs are censored "
                "if any gap before the first observed crossing exceeds max_gap_s."
            ),
            "eta_reference_ts": "eval_ts",
            "eta_formula": "(threshold - y_hat_at_eta_ref) / slope",
        },
        "counts": {
            "total_cutoffs": len(records),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "already_exceeded_excluded": already_exceeded_count,
            "censored_excluded": censored_count,
            "suppressed_no_valid_head": suppressed_count,
            "eta_error_n": len(eta_errors),
        },
        "metrics": {
            "false_warning_rate_fpr": _ratio(fp, fp + tn),
            "false_discovery_rate_fdr": _ratio(fp, tp + fp),
            "precision": _ratio(tp, tp + fp),
            "recall": _ratio(tp, tp + fn),
            "eta_mae_s": eta_mae,
            "eta_rmse_s": eta_rmse,
            "eta_bias_s": eta_bias,
            "tp_lead_time": lead_stats,
        },
        "records": records,
    }


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Standalone read-only OLS trend predictor (baseline).")
    ap.add_argument("--db-path", default="data/monitor.db", help="Path to SQLite DB (opened read-only).")
    ap.add_argument("--device", default="laptop-01", help="Target device_id (and hardware target_device_id).")
    ap.add_argument(
        "--dataset-kind",
        default=DEFAULT_DATASET_KIND,
        choices=VALID_DATASET_KINDS,
        help="Explicit dataset provenance (never inferred from db path or device id).",
    )
    ap.add_argument(
        "--eval-config-json",
        default="",
        help="Optional JSON file with explicit EvalConfig values (does not independently verify a running evaluator).",
    )
    ap.add_argument(
        "--strict-runtime-thresholds",
        action="store_true",
        help="Suppress forecasts if effective evaluator runtime thresholds are not verified.",
    )
    ap.add_argument("--json", action="store_true", help="Output JSON.")
    return ap.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    cfg = PredictorConfig(strict_runtime_thresholds=args.strict_runtime_thresholds)
    payload = forecast_device_from_db(
        db_path=args.db_path,
        device_id=args.device,
        eval_config_json=args.eval_config_json or None,
        cfg=cfg,
        dataset_kind=args.dataset_kind,
    )
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=False))
    else:
        print(f"{payload['model_label']} | device={payload['device_id']} | dataset={payload['dataset_kind']}")
        print(
            f"thresholds={payload['thresholds']['source']} "
            f"(explicit={payload['thresholds']['explicitly_supplied']}, "
            f"runtime_verified={payload['thresholds']['runtime_verified']})"
        )
        for mid in METRIC_ORDER:
            m = payload["metrics"][mid]
            print(
                f"  {mid:12s} status={m['status']:21s} val={m['latest_value']} {m['unit']} "
                f"thr={m['threshold']} {m['unit']} slope={m['slope']} {m['rate_unit']} "
                f"eta={m['eta_s']}s r2={m['r2']} reason={m['suppression_reason']}"
            )
    if args.strict_runtime_thresholds and not payload["thresholds"]["runtime_verified"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
