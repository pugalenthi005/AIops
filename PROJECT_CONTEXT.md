# Project Context

Last updated: 2026-12-23
Repository: https://github.com/pugalenthi005/AIops
Frozen prototype checkpoint: `9ae6eae` (2026-12-23)
(`feat: complete integrated laptop and ESP32 demo lifecycle`)

## Objective

Build an AIOps monitoring prototype in two stages:

1. **Done:** laptop + ESP32 + DS18B20 prototype completed and frozen at
   `9ae6eae` (2026-12-23).
2. **Afterward:** integrate Raspberry Pi 4 and cooling fan, once delivered.

## Scope

In scope for the current prototype:

- Laptop CPU/RAM/disk/thermal telemetry (`agent.py`)
- ESP32 + DS18B20 temperature sensing over serial (`firmware/`, `serial_bridge.py`)
- Gateway/web/API/DB probing (`probe_runner.py`)
- Local ingest API, SQLite storage, evaluation, tickets and SMTP alerts
  (`ingest_api.py`, `db.py`, `evaluator.py`, `notifier.py`)

Verified milestones:

- `7694d57` (2026-12-22): resource-validation harness hardening completed;
  12/12 unit tests passed; 6/6 synthetic scenarios passed; 72 successful
  assertions; 22/22 SMTP messages reconciled.
- Milestone 3, `5d7c485` (2026-12-23): dashboard implementation committed
  and pushed; all 6 regression tests passed; original `monitor.db` hash
  unchanged. Dashboard ticket closure remains disabled when backend
  database identity cannot be verified.

- OLS predictive monitoring, `0283e8c` + `99d065d` (2026-12-23):
  standalone OLS predictor 11/11 tests passed, dashboard regression 6/6
  passed, predictive dashboard integration 7/7 passed — **24/24 total**.
  Core modules and `monitor.db` unchanged.

- Integrated demo freeze, `9ae6eae` (2026-12-23):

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

Research limitations:

- OLS is an unvalidated preliminary predictive baseline.
- Runtime threshold identity remains unverified.
- Physical CPU stress test aborted by thermal guard.
- Real RAM/disk stress and DS18B20 disconnect tests deferred.
- Notifications use mock SMTP, not external email.
- Final post-demo shutdown/hash check must be confirmed.

Deferred (not passed and not failed):

- Real CPU stress validation (thermal guard aborted)
- Real RAM and disk stress validation
- DS18B20 disconnect test
- Raspberry Pi 4 and fan integration

## Roles and working rules

- **ChatGPT** — architecture lead and independent reviewer.
- **Gemini** — implementation developer.
- **Milo** — version control and documentation manager: repository hygiene,
  context/architecture/roadmap/test-results/changelog maintenance, diff review,
  and preventing accidental commits of credentials, databases and temporary
  artifacts.
- Core application code is never modified without approval.
- Documentation changes are committed separately from code changes.
- Unverified or deferred tests are never marked as passed.
- Each verified implementation milestone is recorded with its commit hash.

## IEEE research preparation

Documentation is kept research-ready:

- Every result records its method (synthetic vs. real hardware), commit hash,
  date, and assertion/scenario counts, so claims are traceable.
- Synthetic and real-hardware results are reported separately; synthetic
  passes are never presented as real-hardware validation.
- Pending/deferred items are listed explicitly as limitations and future work,
  not omitted.
- Raw experiment runs, databases and credentials stay out of git; only
  harnesses and summarized, verified results are recorded.
- When figures/tables are added later, they must be generated from recorded
  verified runs, with the source commit noted.
