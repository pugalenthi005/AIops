# AIOps Prototype

Laptop + ESP32 + DS18B20 AIOps monitoring prototype. The system collects
laptop resource telemetry and ESP32/DS18B20 temperature readings, ingests them
through a local API, evaluates threshold/heartbeat conditions, records tickets
and events, and sends alerts.

> **Status (2026-12-23):** Milestone 3 dashboard implemented at checkpoint
> `5d7c485`; **all 6 dashboard regression tests passed** and the original
> `monitor.db` hash was unchanged. Visual/live dashboard verification is
> **not yet confirmed**. Next milestone: OLS-based predictive monitoring.
> See [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md).

## Primary objective

Complete the **laptop + ESP32 prototype first**. Integrate the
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
| `dashboard.py` | Local read-only monitoring dashboard (Milestone 3) |
| `mock_smtp.py` | Local SMTP capture server for safe rehearsal |
| `demo_target.py` | Simulated local target service (not production) |
| `firmware/heartbeat/heartbeat.ino` | ESP32 + DS18B20 firmware (GPIO 4) |
| `experiments/` | Validation/pilot harnesses (runs and backups are git-ignored) |
| `tests/` | Phase verification scripts and regression unit tests |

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
