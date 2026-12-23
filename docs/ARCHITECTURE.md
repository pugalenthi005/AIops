# Architecture

Last updated: 2026-12-23 · Frozen checkpoint: `9ae6eae`

## Current prototype (laptop + ESP32)

```text
ESP32 + DS18B20 ──serial──> serial_bridge.py ──┐
Laptop metrics  ──────────> agent.py ──────────┤
Gateway/web/API/DB probes > probe_runner.py ───┤
                                               v
                                   collector_http.py (HTTP POST)
                                               v
                                        ingest_api.py
                                               v
                                            db.py (SQLite)
                                               v
                                         evaluator.py
                                    (thresholds, hysteresis,
                                     heartbeats, tickets, events)
                                               v
                                          notifier.py ──> SMTP
                                               (mock_smtp.py for rehearsal)
```

## Components

| Component | Responsibility |
|---|---|
| `firmware/heartbeat/heartbeat.ino` | ESP32 reads DS18B20 on GPIO 4 (OneWire/DallasTemperature), prints temperature over Serial at 115200 baud every 1 s |
| `serial_bridge.py` | Parses ESP32 serial lines, builds hardware payloads, posts them to the ingest API; handles port open/close, silence and reconnect diagnostics |
| `agent.py` | Collects laptop CPU/RAM/disk and CPU temperature metrics, posts samples |
| `probe_runner.py` | Probes default gateway, web, API-live and API-DB endpoints, posts probe cycles |
| `collector_http.py` | Shared, retry-aware HTTP sample posting used by the collectors |
| `ingest_api.py` | Validates payloads/tokens/profiles, classifies delay, stores samples; rejects malformed or duplicate-key JSON |
| `db.py` | SQLite connection, schema init, write transactions, payload hashing, probe-cycle classification |
| `evaluator.py` | Threshold classification with deadband hysteresis, heartbeat evaluation, ticket open/reopen/recover, event logging, alert enqueueing |
| `notifier.py` | Sends queued alerts via SMTP, recovers stale sending state, loads recipients |
| `mock_smtp.py` | Local SMTP capture server for safe alert rehearsal |
| `predictor.py` | Standalone OLS linear-trend predictor (`ols_linear_v1_baseline`), a preliminary predictive baseline: read-only, decoupled from deterministic monitoring/ticketing, explicit dataset provenance, confidence `UNVALIDATED_PRELIMINARY_HEURISTIC` |
| `dashboard.py` | Local read-only Flask dashboard with predictive monitoring panel: reads SQLite via a read-only URI (`mode=ro`, `PRAGMA query_only=ON`); the only mutating operation proxies authenticated operator ticket closure to a validated loopback ingest API when both services are verified to target the same live database. Ticket closure stays disabled when backend database identity cannot be verified. Never reads `config/tokens.json`; never persists or logs operator tokens |
| `demo_target.py` | Simulated local web/API/DB target for rehearsal (not production) |
| `demo_stack.py` | Single-command lifecycle manager for the frozen demo: starts/stops the 9 services against isolated `data/demo_milestone5.db`, injects/recovers simulated faults, reports status; never modifies core modules, thresholds, `data/monitor.db` or `experiments/`, and never reads/logs `config/tokens.json` |

Configuration is via `AIOPS_*` environment variables (ingest URL, token names,
serial port/baud, SMTP settings, probe URLs, DB paths). Secret values live in
local ignored files/environment only.

## Validation harnesses

- `experiments/p74c_pilot.py` — isolated HTTP fault trials with provenance.
- `experiments/p74d_hw_pilot.py` — hardware/infrastructure fault validation.
- `experiments/p74d_usb_hotplug_diag.py` — ESP32 USB hotplug serial diagnostic.
- `experiments/p74e_resource_validation.py` — Milestone 2b CPU/RAM/disk/thermal
  validation: Track A (synthetic, deterministic HTTP telemetry) and Track B
  (real, bounded laptop workloads). Uses an isolated DB and does not modify
  core modules, thresholds, schemas, `config/tokens.json` or `data/monitor.db`.
- `tests/verify_phase7_2.py`, `tests/verify_phase7_4.py` — phase verification.
- `tests/test_dashboard.py` — 6 isolated fixture-based dashboard regression
  tests (freshness, provenance/labelling, device separation, loopback/proxy
  validation, auth/CSRF/DB-mismatch ticket closure, HTML security/refresh).
  Never modifies `data/monitor.db`, `config/tokens.json`, or any core module.
- `tests/test_p74e_resource_validation.py` — 12 mocked regression unit tests for
  the hardened harness guards (workload deadlines, pinned CPU-sensor
  non-substitution, RAM/swap safety guards, exclusive disk creation and mount
  identity, post-cleanup PASS gating, SMTP multiset reconciliation). No
  physical stress workloads are executed by these unit tests.

## Frozen demo and limitations

The completed laptop + ESP32 prototype is frozen at `9ae6eae` (2026-12-23);
see the demo runbook in the README. Limitations: OLS is an unvalidated
preliminary predictive baseline; runtime threshold identity remains
unverified; notifications use mock SMTP, not external email; the final
post-demo shutdown/hash check must be confirmed.
- **Raspberry Pi 4 node + cooling-fan control** — deferred until delivery;
  to be integrated after the laptop + ESP32 prototype is complete.
