# Changelog

Verified milestones only. Documentation changes are committed separately
from code changes.

## 2026-12-23

### Code

- `5d7c485` — `feat: add secure monitoring dashboard with regression tests`
  (Milestone 3): dashboard implementation committed and pushed; **all 6
  regression tests passed**; original `monitor.db` hash unchanged;
  dashboard ticket closure remains disabled when backend database identity
  cannot be verified. Visual/live dashboard verification is **not yet
  confirmed**. Next milestone: OLS-based predictive monitoring.
  Deferred: real CPU stress validation (thermal guard aborted), real RAM
  and disk stress validation, DS18B20 disconnect test, Raspberry Pi 4 and
  fan integration.

## 2026-12-22

### Code

- `7694d57` — `test: harden resource validation guards and add regression tests`:
  resource-validation harness hardening completed; **12/12 unit tests passed**,
  **6/6 synthetic scenarios passed**, **72 successful assertions**,
  **22/22 SMTP messages reconciled**. Real workload validation, dashboard and
  predictive analytics remain pending. No core modules changed in this commit.
- `9ddb1c0` — `test: validate synthetic resource monitoring scenarios`:
  added `experiments/p74e_resource_validation.py` (Milestone 2b resource
  validation harness). Synthetic resource validation **6/6 PASS**,
  **72 successful assertions**. Real CPU/RAM/disk validation remains
  pending safety fixes; see `docs/TEST_RESULTS.md`.
- `d02b159` — `Initial project import`: laptop-side collectors, ingest API,
  evaluator, notifier, ESP32/DS18B20 firmware, experiment pilots and phase
  verification scripts.

### Documentation

- Added README, project context, architecture, roadmap/pending tasks, test
  results, research notes and this changelog; updated them for checkpoint
  `7694d57` and `5d7c485`. No core application code changed.
