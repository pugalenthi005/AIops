# Research Notes (IEEE preparation)

Last updated: 2026-12-23 · Frozen checkpoint: `9ae6eae`

These notes record method, results and limitations in a form suitable for
later IEEE paper preparation. Only verified results are stated as results;
pending/deferred work is listed as limitation/future work.

## System under study

Laptop + ESP32 + DS18B20 AIOps monitoring prototype: laptop resource
telemetry and ESP32 temperature sensing are ingested by a local API, stored in
SQLite, evaluated for threshold/heartbeat conditions with hysteresis, and
turned into tickets and SMTP alerts. See [ARCHITECTURE.md](ARCHITECTURE.md).

## Validation method

Two tracks, reported separately:

- **Track A (synthetic):** deterministic HTTP telemetry against an isolated
  database, verifying exact thresholds, deadband hysteresis, recovery,
  recurrence, classification, `shared_thermal` isolation and SMTP delivery
  (`experiments/p74e_resource_validation.py`).
- **Track B (real):** bounded laptop workloads observed by the real agent
  (CPU, RAM, dedicated-mount disk; no thermal stress test). **Pending.**
- **Regression unit tests:** mocked tests of the harness safety guards
  (`tests/test_p74e_resource_validation.py`); no physical stress workloads.

## Verified results

| Date | Checkpoint | Result |
|---|---|---|
| 2026-12-22 | `9ddb1c0` | Synthetic resource validation 6/6 PASS, 72 successful assertions |
| 2026-12-22 | `7694d57` | Harness hardening completed; 12/12 unit tests passed; 6/6 synthetic scenarios passed; 72 successful assertions; 22/22 SMTP messages reconciled |
| 2026-12-23 | `5d7c485` | Milestone 3 dashboard implemented; all 6 regression tests passed; original `monitor.db` hash unchanged; ticket closure disabled when backend DB identity cannot be verified |
| 2026-12-23 | `99d065d` | OLS predictive monitoring integrated into dashboard; standalone predictor 11/11, dashboard regression 6/6, predictive integration 7/7 — 24/24 total; core modules and `monitor.db` unchanged |
| 2026-12-23 | `9ae6eae` | Completed laptop + ESP32 prototype frozen; 9/9 services started without duplication on repeated startup; live laptop/ESP32 telemetry, dashboard and OLS panel working; simulated web failure HTTP 503; ticket #3 OPEN -> RECOVERED -> CLOSED with authenticated closure HTTP 200; 6 mock SMTP notifications; 24 regression tests passed; earlier shutdown preserved all 198 experiment files |

SMTP reconciliation (22/22) means every expected alert message was accounted
for in the captured mailbox by multiset comparison — no missing or extra
alerts in the synthetic scenarios.

## Limitations and threats to validity

- Synthetic telemetry validates logic and thresholds, not real sensor or
  workload behaviour; real workload validation is still pending.
- Two additional recovered heartbeat tickets observed during restart are
  not attributed to the simulated web fault.
- Notifications use mock SMTP, not external email.
- Runtime threshold identity remains unverified, and the final post-demo
  shutdown/hash check must be confirmed.
- OLS linear-trend forecasting is a preliminary predictive baseline only.
  Tests to date are isolated/synthetic; real-world predictive accuracy is
  not yet validated, so no accuracy claim is made. Dataset provenance
  (synthetic fixture / real world / mixed / unknown) must stay explicit
  and is never inferred from paths or device IDs.
- Real CPU stress validation was aborted by the thermal guard; real RAM
  and disk stress validation are deferred.
- DS18B20 disconnect behaviour is deferred.
- Raspberry Pi 4 and cooling-fan integration are deferred until delivery;
  no edge-node or closed-loop cooling results exist yet.
- Single-prototype, single-laptop setup; generalisation requires more
  devices/environments.

## Reproducibility

- Each result is tied to a commit hash; harnesses and unit tests are in
  `experiments/` and `tests/`.
- Raw runs, databases and credentials are git-ignored and must not be
  committed; figures/tables for a paper must be generated from recorded
  verified runs with the source commit noted.
