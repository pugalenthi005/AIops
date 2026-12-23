# Roadmap & Pending Tasks

Last updated: 2026-12-23 · Verified checkpoint: `5d7c485`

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

## Next milestone

- [ ] OLS-based predictive monitoring.

## Pending verification

- [ ] Visual/live dashboard verification — **not yet confirmed**.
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
