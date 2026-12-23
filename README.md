# AIOps Prototype

Laptop + ESP32 + DS18B20 AIOps monitoring prototype. The system collects
laptop resource telemetry and ESP32/DS18B20 temperature readings, ingests them
through a local API, evaluates threshold/heartbeat conditions, records tickets
and events, and sends alerts.

> **Status (2026-12-23):** Completed laptop + ESP32 prototype **frozen at
> commit `9ae6eae`**. All 9 services started, live laptop/ESP32 telemetry
> and the dashboard + OLS predictive panel verified, ticket #3 completed
> OPEN -> RECOVERED -> CLOSED, and 24 regression tests passed. OLS remains
> an unvalidated preliminary baseline. See
> [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md).

## Primary objective

The **laptop + ESP32 prototype is complete and frozen at `9ae6eae`**
(2026-12-23). Integrate the
**Raspberry Pi 4 and cooling fan afterward**, once that hardware is delivered.

## Team roles

| Role | Who |
|---|---|
| Owner | Pugalenthi |
| Architecture lead / independent reviewer | ChatGPT |
| Implementation developer | Gemini |
| Version control & documentation manager | Milo |

Core application code is not modified without approval. Documentation changes
are committed separately from code changes. Unverified or deferred tests are
never marked as passed.

## Repository map

| Path | Purpose |
|---|---|
| `agent.py` | Laptop resource/thermal metric collection |
| `collector_http.py` | Shared HTTP sample posting for collectors |
| `serial_bridge.py` | ESP32 DS18B20 serial-to-HTTP bridge |
| `probe_runner.py` | Gateway / web / API / DB probes |
| `ingest_api.py` | Telemetry ingest API and validation |
| `db.py` | SQLite storage layer |
| `evaluator.py` | Threshold, heartbeat, ticket and alert evaluation |
| `notifier.py` | SMTP alert delivery from the outbox |
| `dashboard.py` | Local read-only monitoring dashboard with OLS predictive panel |
| `predictor.py` | Standalone OLS linear-trend predictor (preliminary baseline) |
| `demo_stack.py` | Single-command demo lifecycle manager (9 services) |
| `mock_smtp.py` | Local SMTP capture server for safe rehearsal |
| `demo_target.py` | Simulated local target service (not production) |
| `firmware/heartbeat/heartbeat.ino` | ESP32 + DS18B20 firmware (GPIO 4) |
| `experiments/` | Validation/pilot harnesses (runs and backups are git-ignored) |
| `tests/` | Phase verification scripts and regression unit tests |

## Demo runbook (single command)

Prerequisites: local `config/tokens.json` present (never commit it), ESP32
connected over USB serial. The demo uses an isolated database
(`data/demo_milestone5.db`) and runtime files under `logs/milestone5/`;
never commit tokens, raw logs or databases.

```bash
python3 demo_stack.py start     # start all 9 services
python3 demo_stack.py status    # services, freshness, DB, fault, SMTP, predictions
python3 demo_stack.py fault web # inject simulated web failure (also: api, db)
python3 demo_stack.py recover   # clear fault, verify HTTP 200 recovery
python3 demo_stack.py stop      # stop only verified tracked demo processes
```

- Dashboard: http://127.0.0.1:5050 - Ingest API: http://127.0.0.1:5000 -
  Simulated target: http://127.0.0.1:8080 - Mock SMTP: 127.0.0.1:1025
- If the ESP32 serial device differs from the default, pass
  `--serial-port <path>` before the subcommand, e.g.
  `python3 demo_stack.py --serial-port /dev/ttyUSB0 start`.
- The 9 services are: mock SMTP, simulated demo target, ingest API,
  evaluator, notifier, dashboard, laptop agent, probe runner and ESP32
  serial bridge. Repeated `start` does not duplicate processes.

## Documentation

- [Project context](PROJECT_CONTEXT.md) — scope, roles, rules, IEEE preparation
- [Architecture](docs/ARCHITECTURE.md) — components and data flow
- [Roadmap & pending tasks](docs/ROADMAP.md) — milestones, pending and deferred work
- [Test results](docs/TEST_RESULTS.md) — verified results only, with provenance
- [Research notes](docs/RESEARCH_NOTES.md) — IEEE-oriented method, results, limitations
- [Changelog](CHANGELOG.md) — verified milestones by commit

## Safety / repository rules

- Never commit credentials, tokens, `.env` files, `config/tokens.json`,
  databases, logs, or temporary experiment artifacts. They are git-ignored;
  keep it that way.
- Configuration is supplied through `AIOPS_*` environment variables or local
  ignored config files — never hard-code secrets.
