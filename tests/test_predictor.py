"""Isolated synthetic unit tests for predictor.py (OLS preliminary baseline)."""
from __future__ import annotations

import dataclasses
import hashlib
import math
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import evaluator  # noqa: E402
import predictor  # noqa: E402


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _make_obs(
    ts: float,
    value: float | None,
    *,
    device_id: str = "laptop-01",
    target_device_id: str | None = None,
    source: str = "laptop_agent",
    boot_id: str = "boot-1",
    session_id: str = "sess-1",
    received_at: float | None = None,
    send_delay_s: float | None = 0.0,
    is_delayed: int = 0,
    sensor_ok: int | None = None,
    row_id: int = 0,
    dataset_kind: str | None = "SYNTHETIC_FIXTURE",
) -> predictor.Observation:
    return predictor.Observation(
        device_id=device_id,
        target_device_id=target_device_id,
        source=source,
        boot_id=boot_id,
        session_id=session_id,
        collected_at=ts,
        received_at=ts if received_at is None else received_at,
        send_delay_s=send_delay_s,
        is_delayed=is_delayed,
        value=value,
        sensor_ok=sensor_ok,
        row_id=row_id,
        dataset_kind=dataset_kind,
    )


def _create_isolated_db(path: Path) -> sqlite3.Connection:
    # Matches live telemetry / hardware_telemetry metric column names.
    conn = sqlite3.connect(str(path))
    conn.execute(
        """
        CREATE TABLE telemetry (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT,
            source TEXT,
            boot_id TEXT,
            session_id TEXT,
            collected_at REAL,
            received_at REAL,
            send_delay_s REAL,
            is_delayed INTEGER,
            cpu REAL,
            ram REAL,
            disk REAL,
            temp REAL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE hardware_telemetry (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT,
            target_device_id TEXT,
            source TEXT,
            boot_id TEXT,
            session_id TEXT,
            collected_at REAL,
            received_at REAL,
            send_delay_s REAL,
            is_delayed INTEGER,
            sensor_ok INTEGER,
            surface REAL
        )
        """
    )
    conn.commit()
    return conn


class PredictorTest(unittest.TestCase):
    live_db = ROOT / "data" / "monitor.db"
    live_db_hash_before: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.live_db_hash_before = _sha256(cls.live_db) if cls.live_db.exists() else None
        cls.eff = predictor.load_effective_thresholds(eval_config=evaluator.EvalConfig())

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.live_db_hash_before is None:
            assert not cls.live_db.exists(), "data/monitor.db was unexpectedly created!"
        else:
            assert cls.live_db.exists(), "data/monitor.db was removed!"
            assert _sha256(cls.live_db) == cls.live_db_hash_before, "data/monitor.db was modified!"

    def test_rising_trend_known_crossing_and_horizon(self) -> None:
        # Linear ramp: 50% -> 75% over 50s (slope = 0.5 %/s); thr = 85% => ETA = 20s at t=50.
        base = 1000.0
        obs = [_make_obs(base + i * 5.0, 50.0 + i * 2.5, row_id=i) for i in range(11)]
        res = predictor.forecast_metric(
            obs,
            metric_id="cpu",
            now_ts=base + 50.0,
            eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE",
            device_id="laptop-01",
        )
        self.assertEqual(res["status"], "WARNING")
        self.assertTrue(res["warning"])
        self.assertAlmostEqual(res["slope"], 0.5, places=4)
        self.assertEqual(res["unit"], "%")
        self.assertEqual(res["rate_unit"], "%/s")
        self.assertAlmostEqual(res["eta_s"], 20.0, places=2)
        self.assertAlmostEqual(res["predicted_crossing_ts"], base + 70.0, places=2)
        self.assertEqual(res["eta_reference_ts"], base + 50.0)
        self.assertEqual(res["eta_formula"], "(threshold - y_hat_at_eta_ref) / slope")
        self.assertEqual(res["confidence_status"], "UNVALIDATED_PRELIMINARY_HEURISTIC")
        self.assertEqual(
            res["heuristic_gates"]["status"],
            "preliminary_experimental_default_unvalidated",
        )

        # Evaluate 4s after latest sample (still fresh within 15s): ETA shrinks by 4s.
        res_later = predictor.forecast_metric(
            obs,
            metric_id="cpu",
            now_ts=base + 54.0,
            eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE",
            device_id="laptop-01",
        )
        self.assertEqual(res_later["status"], "WARNING")
        self.assertAlmostEqual(res_later["eta_s"], 16.0, places=2)
        self.assertAlmostEqual(res_later["predicted_crossing_ts"], base + 70.0, places=2)

        # Slow ramp with ETA > 120s -> OUT_OF_HORIZON, no warning.
        slow_obs = [_make_obs(base + i * 5.0, 50.0 + i * 0.5, row_id=i) for i in range(11)]
        res_far = predictor.forecast_metric(
            slow_obs,
            metric_id="cpu",
            now_ts=base + 50.0,
            eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE",
            device_id="laptop-01",
        )
        self.assertEqual(res_far["status"], "OUT_OF_HORIZON")
        self.assertFalse(res_far["warning"])
        self.assertAlmostEqual(res_far["eta_s"], 300.0, places=2)  # (85.0 - 55.0) / 0.1 = 300.0s

    def test_stable_decreasing_and_metric_specific_slope_floors(self) -> None:
        base = 2000.0
        flat = [_make_obs(base + i * 5.0, 60.0, row_id=i) for i in range(8)]
        r_flat = predictor.forecast_metric(
            flat, "cpu", now_ts=base + 35.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_flat["status"], "STABLE_OR_FALLING")
        self.assertFalse(r_flat["warning"])
        self.assertIsNone(r_flat["r2"])

        falling = [_make_obs(base + i * 5.0, 80.0 - i * 1.5, row_id=i) for i in range(8)]
        r_fall = predictor.forecast_metric(
            falling, "cpu", now_ts=base + 35.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_fall["status"], "STABLE_OR_FALLING")
        self.assertFalse(r_fall["warning"])
        self.assertLess(r_fall["slope"], 0.0)

        # Slope 0.01 %/s is below cpu floor (0.05 %/s) but above disk floor (0.005 %/s).
        # Keep CPU strictly below 85% and use separate disk observations near 90%.
        gentle_cpu = [_make_obs(base + i * 10.0, 83.5 + i * 0.1, row_id=i) for i in range(8)]
        gentle_disk = [_make_obs(base + i * 10.0, 88.5 + i * 0.1, row_id=i) for i in range(8)]
        r_cpu = predictor.forecast_metric(
            gentle_cpu, "cpu", now_ts=base + 70.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        r_disk = predictor.forecast_metric(
            gentle_disk, "disk", now_ts=base + 70.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_cpu["status"], "STABLE_OR_FALLING")
        self.assertEqual(r_disk["status"], "WARNING")
        self.assertTrue(r_disk["warning"])

    def test_noisy_observations_suppressed_by_preliminary_guards(self) -> None:
        base = 3000.0
        jitter = [-12.0, 11.0, -10.0, 12.0, -11.0, 10.0, -9.0, 11.0, -8.0, 10.0]
        # Baseline 60.0 keeps all points in [48.0, 77.2] (< 85%) with R^2 ~= 0.1639 < 0.60.
        noisy = [
            _make_obs(base + i * 5.0, 60.0 + i * 0.8 + jitter[i], row_id=i)
            for i in range(len(jitter))
        ]
        res = predictor.forecast_metric(
            noisy, "cpu", now_ts=base + 45.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(res["status"], "LOW_CONFIDENCE_NOISE")
        self.assertFalse(res["warning"])
        self.assertFalse(res["heuristic_gates"]["r2_passed"])

        vals = [60.0, 63.0, 64.0, 69.0, 70.0, 76.0, 77.0, 82.0, 84.0]
        edge_noisy = [_make_obs(base + i * 5.0, v, row_id=i) for i, v in enumerate(vals)]
        strict_cfg = predictor.PredictorConfig(max_rse_to_margin_ratio=0.10)
        res_edge = predictor.forecast_metric(
            edge_noisy, "cpu", now_ts=base + 40.0, eff=self.eff, cfg=strict_cfg,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(res_edge["status"], "LOW_CONFIDENCE_NOISE")
        self.assertFalse(res_edge["warning"])
        self.assertTrue(res_edge["heuristic_gates"]["r2_passed"])
        self.assertFalse(res_edge["heuristic_gates"]["noise_guard_passed"])

    def test_already_exceeded_and_non_positive_eta(self) -> None:
        base = 4000.0
        hot = [
            _make_obs(base, 86.0, row_id=1),
            _make_obs(base + 5.0, 88.0, row_id=2),
        ]
        r_hot = predictor.forecast_metric(
            hot, "cpu", now_ts=base + 5.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_hot["status"], "ALREADY_EXCEEDED")
        self.assertFalse(r_hot["warning"])

        vals = [75.0, 77.0, 79.0, 81.0, 83.0, 84.9]
        obs_cross = [_make_obs(base + i * 5.0, v, row_id=i) for i, v in enumerate(vals)]
        r_proj = predictor.forecast_metric(
            obs_cross, "cpu", now_ts=base + 29.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_proj["status"], "NON_POSITIVE_ETA")
        self.assertFalse(r_proj["warning"])

    def test_stale_invalid_disconnected_suppress_without_fallback(self) -> None:
        base = 5000.0
        healthy_ramp = [
            _make_obs(base + i * 5.0, 50.0 + i * 2.5, row_id=i) for i in range(9)
        ]  # latest healthy at base+40

        # 1) Stale latest (20s old > 15s max_sample_age_s)
        r_stale = predictor.forecast_metric(
            healthy_ramp, "cpu", now_ts=base + 60.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_stale["status"], "STALE_DATA")
        self.assertFalse(r_stale["warning"])
        self.assertIsNone(r_stale["eta_s"])

        # 2) Exercises evaluator.is_sample_fresh 3-tuple return via send_delay_s > max_sample_age_s
        high_tx = healthy_ramp + [
            _make_obs(
                base + 45.0, 75.0,
                received_at=base + 45.5, send_delay_s=18.0, is_delayed=0, row_id=98,
            )
        ]
        r_tx = predictor.forecast_metric(
            high_tx, "cpu", now_ts=base + 45.5, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_tx["status"], "STALE_DATA")
        self.assertTrue(r_tx["suppression_reason"].startswith("evaluator_stale_age_"))

        # 3) Delayed latest sample
        delayed_tail = healthy_ramp + [
            _make_obs(base + 45.0, 75.0, is_delayed=1, row_id=99)
        ]
        r_del = predictor.forecast_metric(
            delayed_tail, "cpu", now_ts=base + 45.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_del["status"], "STALE_DATA")
        self.assertEqual(r_del["suppression_reason"], "latest_sample_delayed")

        # 4) Old delayed backfill arriving later must NOT suppress healthy head sample
        old_backfill = healthy_ramp + [
            _make_obs(base + 10.0, 40.0, received_at=base + 41.0, is_delayed=1, row_id=100)
        ]
        r_ok = predictor.forecast_metric(
            old_backfill, "cpu", now_ts=base + 40.5, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_ok["status"], "WARNING")

        # 5) Hardware DS18B20 disconnect (sensor_ok=0) & -127.0 sentinel after healthy ramp
        hw_ramp = [
            _make_obs(
                base + i * 5.0, 38.0 + i * 0.5,
                device_id="esp32-01", target_device_id="laptop-01",
                source="esp32_serial", sensor_ok=1, row_id=i,
            )
            for i in range(9)
        ]
        hw_disc = hw_ramp + [
            _make_obs(
                base + 45.0, 42.5,
                device_id="esp32-01", target_device_id="laptop-01",
                source="esp32_serial", sensor_ok=0, row_id=90,
            )
        ]
        r_disc = predictor.forecast_metric(
            hw_disc, "surface_temp", now_ts=base + 45.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_disc["status"], "SENSOR_DISCONNECTED")
        self.assertFalse(r_disc["warning"])

        hw_sentinel = hw_ramp + [
            _make_obs(
                base + 45.0, -127.0,
                device_id="esp32-01", target_device_id="laptop-01",
                source="esp32_serial", sensor_ok=1, row_id=91,
            )
        ]
        r_sent = predictor.forecast_metric(
            hw_sentinel, "surface_temp", now_ts=base + 45.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_sent["status"], "INVALID_LATEST_SAMPLE")

        # 6) Missing value + missing collected_at arriving latest by received_at
        corrupt_head = healthy_ramp + [
            predictor.Observation(
                device_id="laptop-01", source="laptop_agent", boot_id="boot-1", session_id="sess-1",
                collected_at=None, received_at=base + 45.0, send_delay_s=0.0,
                is_delayed=0, value=None, row_id=200,
            )
        ]
        r_corrupt = predictor.forecast_metric(
            corrupt_head, "cpu", now_ts=base + 45.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_corrupt["status"], "STALE_DATA")
        self.assertEqual(r_corrupt["suppression_reason"], "invalid_collected_at")
        self.assertFalse(r_corrupt["warning"])

        # 7) NaN latest value with valid timestamp
        nan_head = healthy_ramp + [_make_obs(base + 45.0, float("nan"), row_id=201)]
        r_nan = predictor.forecast_metric(
            nan_head, "cpu", now_ts=base + 45.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r_nan["status"], "INVALID_LATEST_SAMPLE")

    def test_insufficient_samples_and_window(self) -> None:
        base = 6000.0
        too_few = [_make_obs(base + i * 10.0, 50.0 + i * 5.0, row_id=i) for i in range(4)]
        self.assertEqual(
            predictor.forecast_metric(
                too_few, "cpu", now_ts=base + 30.0, eff=self.eff,
                dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
            )["status"],
            "INSUFFICIENT_DATA",
        )
        too_short = [_make_obs(base + i * 2.0, 50.0 + i * 1.0, row_id=i) for i in range(6)]
        self.assertEqual(
            predictor.forecast_metric(
                too_short, "cpu", now_ts=base + 10.0, eff=self.eff,
                dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
            )["status"],
            "INSUFFICIENT_DATA",
        )

    def test_multi_device_and_collector_restart_isolation_db(self) -> None:
        base = 7000.0
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "monitor.db"  # Deliberately named monitor.db to test provenance rule.
            conn = _create_isolated_db(db_path)
            for i in range(7):
                t = base + i * 5.0
                conn.execute(
                    "INSERT INTO telemetry (device_id,source,boot_id,session_id,collected_at,received_at,send_delay_s,is_delayed,cpu,ram,disk,temp) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("laptop-01", "laptop_agent", "boot-1", "sess-1", t, t, 0.0, 0, 55.0 + i * 3.0, 40.0, 50.0, 60.0),
                )
            for i in range(2):
                t = base + 35.0 + i * 5.0
                conn.execute(
                    "INSERT INTO telemetry (device_id,source,boot_id,session_id,collected_at,received_at,send_delay_s,is_delayed,cpu,ram,disk,temp) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("laptop-01", "laptop_agent", "boot-1", "sess-2", t, t, 0.0, 0, 76.0 + i * 2.0, 40.0, 50.0, 60.0),
                )
            for i in range(9):
                t = base + i * 5.0
                conn.execute(
                    "INSERT INTO telemetry (device_id,source,boot_id,session_id,collected_at,received_at,send_delay_s,is_delayed,cpu,ram,disk,temp) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("pi4-01", "pi_agent", "boot-pi", "sess-pi", t, t, 0.0, 0, 50.0 + i * 3.0, 40.0, 50.0, 60.0),
                )
            for i in range(9):
                t = base + i * 5.0
                conn.execute(
                    "INSERT INTO hardware_telemetry (device_id,target_device_id,source,boot_id,session_id,collected_at,received_at,send_delay_s,is_delayed,sensor_ok,surface) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    ("esp32-01", "laptop-01", "esp32_serial", "boot-e", "sess-e", t, t, 0.0, 0, 1, 38.0 + i * 0.5),
                )
            conn.commit()
            conn.close()

            laptop_out = predictor.forecast_device_from_db(db_path, "laptop-01", now_ts=base + 40.0)
            self.assertEqual(laptop_out["dataset_kind"], "UNKNOWN")
            self.assertFalse(laptop_out["thresholds"]["explicitly_supplied"])
            self.assertFalse(laptop_out["thresholds"]["runtime_verified"])
            self.assertEqual(laptop_out["metrics"]["cpu"]["status"], "INSUFFICIENT_DATA")
            self.assertGreater(laptop_out["metrics"]["cpu"]["excluded_other_series"], 0)
            self.assertEqual(laptop_out["metrics"]["surface_temp"]["status"], "WARNING")

            pi_out = predictor.forecast_device_from_db(
                db_path, "pi4-01", now_ts=base + 40.0, dataset_kind="SYNTHETIC_FIXTURE"
            )
            self.assertEqual(pi_out["metrics"]["cpu"]["status"], "WARNING")
            self.assertEqual(pi_out["metrics"]["surface_temp"]["status"], "NO_DATA")

            with self.assertRaises(ValueError):
                predictor.validate_dataset_kind("LIVE_PROD")

    def test_effective_thresholds_and_strict_mode(self) -> None:
        custom_cfg = dataclasses.replace(
            evaluator.EvalConfig(),
            cpu_open_threshold=70.0,
            cpu_recover_threshold=65.0,
        )
        eff_custom = predictor.load_effective_thresholds(eval_config=custom_cfg)
        self.assertTrue(eff_custom.explicitly_supplied)
        self.assertFalse(eff_custom.runtime_verified)
        self.assertEqual(eff_custom.verification_status, "UNVERIFIED_EXPLICIT_CONFIG")
        self.assertIsNotNone(eff_custom.warning)
        self.assertEqual(eff_custom.values["cpu"], 70.0)

        full_json = dataclasses.asdict(custom_cfg)
        eff_json = predictor.load_effective_thresholds(eval_config_json=full_json)
        self.assertTrue(eff_json.explicitly_supplied)
        self.assertFalse(eff_json.runtime_verified)
        self.assertEqual(eff_json.verification_status, "UNVERIFIED_EXPLICIT_CONFIG")

        eff_partial = predictor.load_effective_thresholds(
            eval_config_json={"cpu_open_threshold": 72.0, "cpu_recover_threshold": 65.0}
        )
        self.assertFalse(eff_partial.explicitly_supplied)
        self.assertFalse(eff_partial.runtime_verified)
        self.assertEqual(eff_partial.verification_status, "UNVERIFIED_PARTIAL_CONFIG")

        with self.assertRaises(ValueError):
            predictor.load_effective_thresholds(eval_config_json={"nonexistent_key": 123})

        eff_unv = predictor.load_effective_thresholds()
        self.assertFalse(eff_unv.explicitly_supplied)
        self.assertFalse(eff_unv.runtime_verified)
        self.assertEqual(eff_unv.verification_status, "UNVERIFIED_CLASS_DEFAULTS")

        obs = [_make_obs(1000.0 + i * 5.0, 50.0 + i * 2.5, row_id=i) for i in range(10)]
        for eff_candidate in (eff_unv, eff_custom, eff_json, eff_partial):
            r_blk = predictor.forecast_metric(
                obs, "cpu", now_ts=1045.0, eff=eff_candidate,
                cfg=predictor.PredictorConfig(strict_runtime_thresholds=True),
                dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
            )
            self.assertEqual(r_blk["status"], "CONFIG_UNVERIFIED")
            self.assertFalse(r_blk["threshold_runtime_verified"])

    def test_retrospective_evaluation_no_temporal_leakage(self) -> None:
        base = 8000.0
        trace = [_make_obs(base + i * 5.0, 50.0, row_id=i) for i in range(9)]  # 0..40
        for j in range(1, 30):  # 45..185 (full 120s window after t=40 and t=55)
            t = base + 40.0 + j * 5.0
            val = 50.0 + j * 10.0 if j <= 5 else 90.0
            trace.append(_make_obs(t, min(val, 95.0), row_id=100 + j))

        def _causal_visible(
            obs_list: list[predictor.Observation],
            cutoff_ts: float,
        ) -> list[predictor.Observation]:
            return [
                o for o in obs_list
                if o.received_at is not None
                and math.isfinite(o.received_at)
                and float(o.received_at) <= cutoff_ts
                and (
                    o.collected_at is None
                    or not math.isfinite(o.collected_at)
                    or float(o.collected_at) <= cutoff_ts
                )
            ]

        fc_trunc = predictor.forecast_metric(
            _causal_visible(trace, base + 40.0),
            "cpu", now_ts=base + 40.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        ev = predictor.evaluate_retrospective_series(
            trace,
            metric_id="cpu",
            eval_timestamps=[base + 40.0, base + 55.0, base + 170.0],
            eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE",
            device_id="laptop-01",
            eval_window_s=120.0,
        )
        r0 = ev["records"][0]
        self.assertEqual(r0["status"], fc_trunc["status"])
        self.assertEqual(r0["warning"], fc_trunc["warning"])
        self.assertEqual(r0["eta_s"], fc_trunc["eta_s"])
        self.assertEqual(r0["ground_truth"], "CROSSING_OBSERVED")

        # eval_ts=55: n=12 (nine 50s + 60, 70, 80) -> R^2 = 841/1573 ~= 0.5346 < 0.60.
        r1 = ev["records"][1]
        self.assertEqual(r1["status"], "LOW_CONFIDENCE_NOISE")
        self.assertFalse(r1["warning"])
        self.assertEqual(r1["ground_truth"], "CROSSING_OBSERVED")
        self.assertAlmostEqual(r1["actual_time_to_cross_s"], 5.0, places=4)
        self.assertAlmostEqual(r1["eta_s"], 2695.0 / 58.0, places=2)
        self.assertAlmostEqual(r1["eta_error_s"], round(r1["eta_s"] - 5.0, 4), places=4)
        fc_t55 = predictor.forecast_metric(
            _causal_visible(trace, base + 55.0),
            "cpu", now_ts=base + 55.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        self.assertEqual(r1["status"], fc_t55["status"])
        self.assertEqual(r1["warning"], fc_t55["warning"])
        self.assertEqual(r1["eta_s"], fc_t55["eta_s"])
        self.assertAlmostEqual(fc_t55["r2"], round(841.0 / 1573.0, 4), places=4)
        self.assertFalse(fc_t55["heuristic_gates"]["r2_passed"])

        # Observation collected before cutoff (39s) but received after (42s) stays hidden in both.
        trace_with_late = trace + [
            _make_obs(base + 39.0, 99.0, received_at=base + 42.0, is_delayed=0, row_id=998)
        ]
        fc_late = predictor.forecast_metric(
            _causal_visible(trace_with_late, base + 40.0),
            "cpu", now_ts=base + 40.0, eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
        )
        ev_late = predictor.evaluate_retrospective_series(
            trace_with_late,
            metric_id="cpu",
            eval_timestamps=[base + 40.0],
            eff=self.eff,
            dataset_kind="SYNTHETIC_FIXTURE",
            device_id="laptop-01",
            eval_window_s=120.0,
        )
        self.assertEqual(ev_late["records"][0]["status"], fc_late["status"])
        self.assertEqual(fc_late["status"], "STABLE_OR_FALLING")
        self.assertEqual(ev_late["records"][0]["eta_s"], fc_late["eta_s"])

        self.assertEqual(ev["counts"]["tp"], 0)
        self.assertEqual(ev["counts"]["fp"], 0)
        self.assertEqual(ev["counts"]["tn"], 0)
        self.assertEqual(ev["counts"]["fn"], 2)  # t=40 (flat) + t=55 (R^2=0.5346 < 0.60)
        self.assertEqual(ev["counts"]["already_exceeded_excluded"], 1)  # t=170 is 90%
        self.assertEqual(ev["counts"]["censored_excluded"], 0)
        self.assertEqual(ev["counts"]["eta_error_n"], 1)
        self.assertEqual(ev["accuracy_claim"], "NOT_CLAIMED_PRELIMINARY_BASELINE_ONLY")
        self.assertAlmostEqual(ev["metrics"]["eta_mae_s"], abs(r1["eta_error_s"]), places=4)

        mixed = [trace[0], _make_obs(base + 5.0, 51.0, dataset_kind="REAL_WORLD", row_id=999)]
        with self.assertRaises(ValueError):
            predictor.evaluate_retrospective_series(
                mixed, "cpu", [base + 5.0], eff=self.eff,
                dataset_kind="SYNTHETIC_FIXTURE", device_id="laptop-01",
            )

    def test_retrospective_evaluation_censors_incomplete_coverage(self) -> None:
        base = 9000.0
        eval_ts = base + 40.0
        win_s = 60.0  # horizon: (40, 100], max_gap_s defaults to 15.0s
        prefix = [_make_obs(base + i * 5.0, 50.0, row_id=i) for i in range(9)]  # 0..40

        def _run(tail: list[predictor.Observation]) -> dict:
            return predictor.evaluate_retrospective_series(
                prefix + tail,
                metric_id="cpu",
                eval_timestamps=[eval_ts],
                eff=self.eff,
                dataset_kind="SYNTHETIC_FIXTURE",
                device_id="laptop-01",
                eval_window_s=win_s,
            )

        # 1) Interior gap (50 -> 80 = 30s) even though trace ends at 100.
        ev_int = _run([_make_obs(base + t, 50.0, row_id=100 + t) for t in (45, 50, 80, 85, 90, 95, 100)])
        self.assertEqual(ev_int["records"][0]["ground_truth"], "CENSORED_INCOMPLETE_WINDOW")
        self.assertEqual(ev_int["records"][0]["censor_reason"], "observation_gap_in_horizon")
        self.assertEqual(ev_int["counts"]["tn"], 0)
        self.assertEqual(ev_int["counts"]["censored_excluded"], 1)

        # 2) Leading gap immediately after head sample (40 -> 65 = 25s).
        ev_lead = _run([_make_obs(base + t, 50.0, row_id=200 + t) for t in (65, 70, 75, 80, 85, 90, 95, 100)])
        self.assertEqual(ev_lead["records"][0]["ground_truth"], "CENSORED_INCOMPLETE_WINDOW")
        self.assertEqual(ev_lead["records"][0]["censor_reason"], "observation_gap_in_horizon")

        # 3) Trailing gap straddling window_end (90 -> 115 = 25s) despite trace_end_ts > 100.
        ev_trail = _run([_make_obs(base + t, 50.0, row_id=300 + t) for t in (45, 50, 55, 60, 65, 70, 75, 80, 85, 90, 115)])
        self.assertEqual(ev_trail["records"][0]["ground_truth"], "CENSORED_INCOMPLETE_WINDOW")
        self.assertEqual(ev_trail["records"][0]["censor_reason"], "observation_gap_in_horizon")

        # 4) Gap before observed crossing (45 -> 70 = 25s) could hide an earlier crossing.
        ev_pre = _run(
            [_make_obs(base + 45, 50.0, row_id=401)]
            + [_make_obs(base + t, 90.0, row_id=400 + t) for t in (70, 75, 80, 85, 90, 95, 100)]
        )
        self.assertEqual(ev_pre["records"][0]["ground_truth"], "CENSORED_INCOMPLETE_WINDOW")
        self.assertEqual(ev_pre["records"][0]["censor_reason"], "gap_before_observed_crossing")

        # 5) Gap strictly AFTER a continuously covered crossing remains valid.
        ev_post = _run([
            _make_obs(base + 45, 60.0, row_id=501),
            _make_obs(base + 50, 70.0, row_id=502),
            _make_obs(base + 55, 80.0, row_id=503),
            _make_obs(base + 60, 90.0, row_id=504),
            _make_obs(base + 90, 90.0, row_id=505),
            _make_obs(base + 100, 90.0, row_id=506),
        ])
        self.assertEqual(ev_post["records"][0]["ground_truth"], "CROSSING_OBSERVED")
        self.assertEqual(ev_post["counts"]["fn"], 1)
        self.assertEqual(ev_post["counts"]["censored_excluded"], 0)

        # 6) Continuous 5s flat window produces NO_CROSSING_OBSERVED (TN).
        ev_ok = _run([_make_obs(base + t, 50.0, row_id=600 + t) for t in range(45, 101, 5)])
        self.assertEqual(ev_ok["records"][0]["ground_truth"], "NO_CROSSING_OBSERVED")
        self.assertEqual(ev_ok["counts"]["tn"], 1)
        self.assertEqual(ev_ok["counts"]["censored_excluded"], 0)

    def test_safe_wrapper_never_raises(self) -> None:
        out = predictor.safe_forecast_device_from_db(
            db_path="/nonexistent/path/does_not_exist.db",
            device_id="laptop-01",
        )
        self.assertFalse(out["available"])
        self.assertIsNotNone(out["error"])
        self.assertEqual(out["metrics"], {})


if __name__ == "__main__":
    unittest.main()
