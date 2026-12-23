# CampusShield AI - Insider Threat & User Behaviour Detection

Hybrid ML + rule-based insider-threat detection for a campus: collectors → ingest API → feature engine → Isolation Forest + rule engine → risk score → alerts → real-time 3D SOC console with explainable alerts, investigation workflow, PDF/CSV reports and a tamper-evident audit trail.

![stack](https://img.shields.io/badge/FastAPI-React%20%2B%20R3F-22d3ee) Python 3.11+ · Node 20+

## Quick start (fastest: one process, SQLite)
```bash
cp .env.example .env                     # then edit the secrets
pip install -r backend/requirements.txt
cd frontend && npm install && npm run build && cd ..
cd backend && python -m uvicorn app.main:app --port 8000
```
Open **http://localhost:8000**. First start generates 240 identities + 14 days of history (~24 k events), trains the model and seeds sample alerts (≈ 10 s). `make run` does the same.

Development with hot reload: `make dev` (API :8000, UI http://localhost:5173).

## Docker (PostgreSQL)
```bash
cp .env.example .env && docker compose up --build
```
UI http://localhost:8080 · API http://localhost:8000/docs

## Accounts
| user | password | role |
|---|---|---|
| admin | Admin@123 | admin - everything incl. rules, thresholds, retrain, users |
| analyst | Analyst@123 | investigate, notes, status changes, exports, simulate |
| viewer | Viewer@123 | read-only |

Change these in Settings → User management before any real use.

## The demo
Overview → **▶ Run Rahul demo** (or `make demo`). Full script: [docs/DEMO.md](docs/DEMO.md). Rahul's risk climbs 0 → 16 → 58 → 76 → 87 → 95 as the new device, 43 restricted files and a 1.2 GB archive arrive; the alert escalates Medium → High → Critical in real time.

## Data sources
| source | how |
|---|---|
| Synthetic generator | UI *Simulate attack ▾*, `python simulator/cli.py scenario bulk_download`, `python simulator/cli.py export-dataset out.csv` (labelled) |
| Windows login monitor | `python collectors/windows_monitor.py --consent --config collectors/config.example.json` (elevated prompt; events 4624/4625 via `wevtutil`) |
| File activity monitor | `python collectors/file_monitor.py --consent --dir ./test_dir --user rahul.cse` (watchdog; only that directory; a `restricted/` sub-folder is reported as restricted access) |
| Linux auth.log | `python collectors/linux_auth.py --consent --file /var/log/auth.log` |
| CSV / JSON import | `python collectors/importer.py data/sample_labelled.csv` or UI-less `POST /api/v1/events/import` |

Collectors authenticate with the `X-API-Key` (`COLLECTOR_API_KEY`) and refuse to start without `--consent`. Run them only on machines you own or are authorised to monitor.

## Detection in one paragraph
Per-user baselines (hours, devices/IPs/countries seen on ≥ 3 days, files/h, MB/h, restricted rate) and per-role peer baselines feed a 17-feature sliding-window vector (5-min bursts, 1-h aggregates, z-scores vs own baseline and peers). An Isolation Forest gives an anomaly score 0-1; 10 editable rules add points and MITRE ATT&CK tags. **risk = 50·A + min(35, 0.8·R) + 10·P·A** with a 6-hour half-life decay (A anomaly, R rule points, P peer deviation) - documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and returned by the API in `explanation.components`. Alerts merge per user, escalate in severity, and honour a cool-down. Every alert carries rule hits, ranked feature contributions and plain-English reasons.

## Model evaluation
Settings → ML model shows precision, recall, F1, ROC-AUC, confusion matrix and a threshold sweep computed on a 30 % hold-out of synthetic labelled windows (typical result: F1 0.8-0.95; it varies run to run because the history is regenerated relative to the current date and the test set contains only ~15-25 attack windows). Admins can retrain from the UI; every model version is kept (`backend/models/`).

## Tests
```bash
cd backend && python -m pytest -q        # 15 tests: auth/RBAC, ingest validation, scoring, brute-force rule, dedup, workflow, reports, audit-chain tamper detection, settings
cd frontend && npx vitest run            # 7 component/helper tests
```

## Security & privacy
bcrypt password hashes · JWT access (30 min) + refresh (7 d) · RBAC enforced server-side on every route · Pydantic validation on all input · login rate limiting (10/min/IP) · CORS allow-list · secrets only from env · SHA-256 hash-chained audit log · pseudonymisation toggle · retention purge (keeps alert evidence) · collectors: consent flag + notice + single-directory scope. **Set `JWT_SECRET` and `COLLECTOR_API_KEY` in `.env` for anything beyond a local demo** - the built-in defaults are for development only.

## Limitations and false positives
* **Synthetic ground truth.** Metrics are measured on generated attacks and are optimistic compared with real campuses; real data has messier routines and different failure modes.
* **Cold start.** Users with < 5 baseline windows fall back to peer statistics and cannot trigger new-device / new-IP flags, so new accounts are both harder to profile and more likely to be flagged as peer outliers.
* **Legitimate bursts look like attacks.** Exam-paper marking, research-data exports, IT maintenance (privilege bursts), a student on a trip (new country) or a replaced laptop (new device) all raise risk. Rules are editable and the false-positive status feeds the weekly false-positive rate, but the model does **not** yet learn from analyst feedback automatically - retrain after tuning.
* **Slow-and-low** drift is the hardest scenario: the baseline adapts a little (EMA, only from benign windows), so a very patient insider may stay under thresholds.
* **File monitor attribution.** `watchdog` cannot tell which OS user touched a file, so events are attributed to the configured demo user. Reads are only visible on Linux (inotify).
* **Windows collector** needs an elevated prompt and parses `wevtutil` XML; it was written to the documented 4624/4625 schema but could not be executed on Windows in the build environment (the Linux parser, file monitor and importer were run end to end).
* **Audit log** is tamper-evident, not tamper-proof (a DB admin could rewrite the whole chain); anchor the head hash externally in production.
* **Schema management** uses SQLAlchemy `create_all` at start-up (Alembic is not wired in). PostgreSQL + docker-compose is configured but was not run in the build environment; SQLite mode is what was tested end to end.
* Single-node design: WebSocket fan-out is in-process (use Redis pub/sub to scale out).
* Time handling: all timestamps are UTC; "office hours" use `LOCAL_OFFSET_MIN` (default IST).

## Layout
```
backend/     FastAPI app (app/: main, engine, ml, features, rules, simulation, seed, reports, security, ws, models) + tests
frontend/    React 18 + TS + Vite + Tailwind + Framer Motion + React Three Fiber + Recharts + TanStack Query + Zustand
collectors/  windows_monitor.py file_monitor.py linux_auth.py importer.py common.py
simulator/   cli.py (demo | scenario | export-dataset)      ml/ train.py      data/ sample_labelled.csv
docs/        ARCHITECTURE.md  DEMO.md  VIVA.md
```
