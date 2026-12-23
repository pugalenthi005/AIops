# Changelog

Verified milestones only. Documentation changes are committed separately
from code changes.

## 2026-12-23

### Code

- `9ae6eae` — `feat: complete integrated laptop and ESP32 demo lifecycle`
  (2026-12-23): **completed laptop + ESP32 prototype frozen** at this
  commit. Verified evidence:
  - All 9 services started successfully.
  - Repeated startup did not duplicate processes.
  - Live laptop and ESP32 telemetry verified.
  - Dashboard and OLS predictive panel working.
  - Simulated web failure returned HTTP 503.
  - Ticket #3 transitioned OPEN -> RECOVERED -> CLOSED.
  - Authenticated closure returned HTTP 200.
  - Six mock SMTP notifications observed in total.
  - 24 dashboard and predictor regression tests passed.
  - Earlier shutdown test preserved all 198 experiment files.
  - Two additional recovered heartbeat tickets were observed during restart;
    they are not attributed to the web fault.
  Limitations:
  - OLS is an unvalidated preliminary predictive baseline.
  - Runtime threshold identity remains unverified.
  - Physical CPU stress test aborted by thermal guard.
  - Real RAM/disk stress and DS18B20 disconnect tests deferred.
  - Notifications use mock SMTP, not external email.
  - Final post-demo shutdown/hash check must be confirmed.
- `99d065d` — `feat: integrate OLS predictive monitoring into dashboard`
  (with `0283e8c` — `feat: add OLS predictive monitoring baseline`):
  standalone OLS predictor **11/11 tests passed**, dashboard regression
  **6/6 passed**, predictive dashboard integration **7/7 passed** —
  **24/24 total**. Core modules and `monitor.db` unchanged. OLS remains a
  preliminary predictive baseline; real-world predictive accuracy is not
  yet validated. Next milestone: final integrated laptop + ESP32 demo.
  Raspberry Pi and fan integration remain deferred.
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
  `7694d57`, `5d7c485`, `99d065d` and `9ae6eae`. No core application code changed.
