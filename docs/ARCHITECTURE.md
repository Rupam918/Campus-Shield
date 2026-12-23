# Architecture

```
 collectors (windows_monitor / file_monitor / linux_auth / importer / simulator)
        │  POST /api/v1/events[/batch]   (X-API-Key or analyst JWT)
        ▼
  validation (Pydantic) ─► normalisation (one event schema, users/devices resolved)
        ▼
  feature engine ─ sliding 1 h window (+ 5-min burst features, z-scores vs own baseline, peer deviation)
        ▼
  ┌────────────── hybrid detector ──────────────┐
  │ Isolation Forest → anomaly 0-1              │
  │ Rule engine (editable) → rule points + MITRE │
  └───────────────────────┬─────────────────────┘
                          ▼
                    risk engine  (0-100, decay)  ──► risk_scores table
                          ▼
                    alert engine (thresholds, de-dup/merge, cool-down, explanation)
                          ▼
        DB (SQLite | PostgreSQL)  +  WebSocket fan-out (/ws/events, /ws/alerts)  ──► React SOC console
```

## Code map (backend/app)
| file | role |
|---|---|
| `models.py` | SQLAlchemy 2 tables: users, accounts, devices, events, user_baselines, risk_scores, alerts, alert_events, notes, audit_logs, rules, model_runs, settings |
| `features.py` | window features, baseline + peer-group computation (shared by training, scoring and rules) |
| `ml.py` | Isolation Forest training/evaluation, versioned `joblib` models, normalised scoring, feature-contribution explanation |
| `rules.py` | 10 default rules (params/points editable at runtime) |
| `engine.py` | ingest → score_user → risk → upsert_alert → audit (hash chain) → publish |
| `simulation.py` | 240-identity campus, routine behaviour, 6 attack scenarios, the Rahul demo story |
| `seed.py` | first-run bootstrap, demo runner, scenario runner |
| `main.py` | REST + WebSocket API, RBAC, report export, static serving of the built UI |

## Risk score
```
instant = 50·A  +  min(35, 0.8·R)  +  10·P·A          (max 95)
final   = max(instant, previous · 0.5^(Δt / 6 h))      (recency decay)
```
* **A** anomaly score 0-1 from the Isolation Forest, normalised between the 98th percentile of training scores (≈ "edge of normal" → 0) and the most extreme training score (→ 1).
* **R** sum of points of the rules that fired in the window (each rule 20-25).
* **P** peer deviation: `clip(peer_z_files / 10, 0, 1)` - how far the user's file-access volume is above their role's average.
* Components are stored in `risk_scores.components` and returned in every alert (`explanation.components`).
* Severity thresholds (editable): low 38, medium 50, high 70, critical 85.

## Explainability
For the alert window's feature vector, each feature is (a) replaced by its training median and the score drop measured (ablation, SHAP-like), and (b) measured as standardised deviation from typical; the two are blended into a stable share. The top 5 become `explanation.contributions` and are rendered as plain English (`engine.explain_text`) next to the rule hits.

## Alert engine
* **Correlation / de-duplication:** while a user has an open (new / investigating / confirmed) alert, new detections update that alert (severity can escalate, evidence events are linked) instead of creating a new one.
* **Cool-down:** after an alert is resolved / false-positive, equal-or-lower-severity re-alerts for that user are suppressed for `cooldown_minutes` (default 30).

## Audit trail
`audit_logs.hash = SHA256(prev_hash | ts | actor | action | target | detail)`. `GET /audit-log` verifies the whole chain and the UI shows "chain intact" or the first broken entry.

## Data model
`users 1─n events n─1 devices`, `users 1─1 user_baselines`, `users 1─n risk_scores`, `users 1─n alerts n─n events (alert_events)`, `alerts 1─n notes`. Console `accounts` (admin/analyst/viewer) are separate from monitored `users`.

## REST API (all under /api/v1)
auth: `POST /auth/login|refresh`, `GET /auth/me` · events: `POST /events`, `POST /events/batch`, `GET /events`, `POST /events/import` · users: `GET /users`, `/users/{id}/profile`, `/users/{id}/risk` · alerts: `GET /alerts`, `/alerts/{id}`, `PATCH /alerts/{id}`, `POST /alerts/{id}/notes` · `GET /incidents` · model: `GET /model/status|metrics`, `POST /model/retrain` (admin) · `GET /stats`, `/graph`, `/audit-log`, `/rules`, `PUT /rules/{id}` (admin), `GET|PUT /settings` (admin), `/admin/accounts` (admin), `/reports/incident/{id}.pdf|csv`, `/reports/weekly[.csv]`, `/simulate/scenario`, `/simulate/demo` · WebSocket: `/ws/events?token=…`, `/ws/alerts?token=…`. Interactive docs at `/docs`.
