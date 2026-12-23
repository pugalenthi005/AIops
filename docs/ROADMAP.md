# Roadmap & Pending Tasks

Last updated: 2026-12-23 · Frozen checkpoint: `9ae6eae`

Primary objective: **complete the laptop + ESP32 prototype first**, then
integrate Raspberry Pi 4 and cooling fan.

## Verified milestones

- [x] Initial project import — `d02b159` (2026-12-22)
- [x] Synthetic resource validation 6/6 PASS, 72 successful assertions —
  `9ddb1c0` (2026-12-22). See [TEST_RESULTS.md](TEST_RESULTS.md).
- [x] Resource-validation harness hardening — `7694d57` (2026-12-22):
  12/12 unit tests passed, 6/6 synthetic scenarios passed, 72 successful
  assertions, 22/22 SMTP messages reconciled.
- [x] Milestone 3 dashboard — `5d7c485` (2026-12-23): dashboard
  implementation committed and pushed; all 6 regression tests passed;
  original `monitor.db` hash unchanged; ticket closure remains disabled
  when backend database identity cannot be verified.

- [x] OLS predictive monitoring — `0283e8c` + `99d065d` (2026-12-23):
  standalone OLS predictor 11/11 tests passed, dashboard regression 6/6
  passed, predictive dashboard integration 7/7 passed (**24/24 total**);
  core modules and `monitor.db` unchanged. OLS is a preliminary predictive
  baseline; real-world predictive accuracy is not yet validated.

- [x] Final integrated laptop + ESP32 demo — prototype **frozen at
  `9ae6eae`** (2026-12-23):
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

## Pending confirmation

- [ ] Final post-demo shutdown/hash check must be confirmed.
- [ ] Runtime threshold identity remains unverified.
- [ ] Tag the first fully verified laptop-prototype checkpoint as a rollback
  point once the pending validation above is verified.

## Deferred

- [ ] Real CPU stress validation — thermal guard aborted.
- [ ] Real RAM stress validation.
- [ ] Real disk stress validation.
- [ ] DS18B20 disconnect test.
- [ ] Raspberry Pi 4 integration — deferred until delivery.
- [ ] Cooling-fan integration — deferred until delivery, after the
  laptop + ESP32 prototype.

Deferred items are neither passed nor failed; they must not be reported as
passed in any status, changelog or research document.
