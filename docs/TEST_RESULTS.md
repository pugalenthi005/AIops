# Test Results

Only verified results are recorded here. Pending and deferred tests are
listed explicitly and are **not** passes.

## 2026-12-23 — Milestone 3 dashboard (`5d7c485`)

- **Dashboard implementation: committed and pushed**
  (`feat: add secure monitoring dashboard with regression tests`;
  adds `dashboard.py` and `tests/test_dashboard.py`)
- **Regression tests: all 6 passed** (isolated fixture-based tests; they
  never modify `data/monitor.db`, `config/tokens.json`, or any core module)
- **Original `monitor.db` hash: unchanged**
- **Safety behaviour:** dashboard ticket closure remains disabled when
  backend database identity cannot be verified.
- **Visual/live dashboard verification: not yet confirmed** — this is not
  a pass and must not be reported as one.

## 2026-12-22 — Resource-validation harness hardening (`7694d57`)

- **Resource-validation harness hardening: completed**
- **Unit tests: 12/12 passed** (`tests/test_p74e_resource_validation.py`,
  mocked regression tests; no physical stress workloads executed)
- **Synthetic scenarios: 6/6 passed**
- **Successful assertions: 72**
- **SMTP messages reconciled: 22/22**
- Verified checkpoint: `7694d57`
  (`test: harden resource validation guards and add regression tests`);
  the commit changes only `experiments/p74e_resource_validation.py` and
  `tests/test_p74e_resource_validation.py` — no core modules.
- Hardening covered by the regression tests includes workload deadlines,
  pinned CPU-sensor non-substitution, deadline-bounded RAM acknowledgement
  reads, unified RAM/swap safety guards, exclusive disk creation with mount
  identity verification, post-cleanup PASS gating, SMTP multiset
  reconciliation, and summary preservation on startup failure/interrupt.
- Real workload validation remains **pending** (see below).

## 2026-12-22 — Synthetic resource validation (`9ddb1c0`)

- **Result: 6/6 PASS**
- **Total successful assertions: 72**
- Verified code commit: `9ddb1c0`
  (`test: validate synthetic resource monitoring scenarios`)
- Harness: `experiments/p74e_resource_validation.py` (Milestone 2b)
- Method: Track A synthetic validation — deterministic HTTP telemetry against
  an isolated database, verifying exact thresholds, deadband hysteresis,
  recovery, recurrence, classification, `shared_thermal` isolation and SMTP
  delivery. The harness does not modify core modules, thresholds, schemas,
  `config/tokens.json` or `data/monitor.db`.
- Note: this is synthetic validation. It does not by itself validate real
  laptop CPU/RAM/disk behaviour under load.

## Pending — not passed

| Test | Status |
|---|---|
| Visual/live dashboard verification | Not yet confirmed |
| OLS-based predictive monitoring | Next milestone (not implemented/verified) |

## Deferred — not passed, not failed

| Test | Reason |
|---|---|
| Real CPU stress validation | Deferred (thermal guard aborted) |
| Real RAM stress validation | Deferred |
| Real disk stress validation | Deferred |
| DS18B20 disconnect test | Deferred |
| Raspberry Pi 4 integration | Deferred until delivery |
| Cooling-fan integration | Deferred until delivery |

## Recording rules

- Record each verified milestone with date, commit hash, harness, method
  (synthetic vs. real), scenario count and assertion count.
- Never mark unverified or deferred tests as passed.
- Keep raw runs, databases and credentials out of git
  (`experiments/runs/`, `data/`, `logs/` are git-ignored).
