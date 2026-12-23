"""CampusShield AI - FastAPI application (REST under /api/v1, WebSockets under /ws)."""
from __future__ import annotations
import asyncio, io, csv, threading, time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from typing import Literal
from fastapi import FastAPI, Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func, or_
from sqlalchemy.orm import Session
from . import ml, seed, engine as eng, reports, simulation as sim
from .config import CORS_ORIGINS, AUTO_SEED, FRONTEND_DIST
from .db import get_db, SessionLocal
from .models import *
from .security import (verify_pw, issue_pair, decode, require, current_account, ingest_actor, rate_limit, hash_pw)
from .timeutil import utcnow
from .ws import hub

@asynccontextmanager
async def lifespan(app: FastAPI):
    hub.loop = asyncio.get_running_loop()
    if AUTO_SEED:
        await asyncio.get_running_loop().run_in_executor(None, seed.bootstrap)
    else:
        seed.init_db()
        with SessionLocal() as db: ml.load_active(db)
    yield

app = FastAPI(title="CampusShield AI", version="1.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_credentials=True, allow_methods=["*"], allow_headers=["*"])
API = "/api/v1"
Analyst = Depends(require("analyst")); AdminOnly = Depends(require("admin")); Any = Depends(current_account)

# ---------------------------------------------------------------- auth
class LoginIn(BaseModel):
    username: str = Field(max_length=64); password: str = Field(max_length=128)
class RefreshIn(BaseModel):
    refresh_token: str

@app.post(f"{API}/auth/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    rate_limit(request, 10, 60)
    acc = db.query(Account).filter_by(username=body.username, active=True).first()
    if not acc or not verify_pw(body.password, acc.password_hash):
        eng.audit(db, body.username[:60], "login_failed", None, {"ip": request.client.host if request.client else None})
        raise HTTPException(401, "Invalid credentials")
    eng.audit(db, acc.username, "login", None, {"role": acc.role})
    return issue_pair(acc)

@app.post(f"{API}/auth/refresh")
def refresh(body: RefreshIn, db: Session = Depends(get_db)):
    p = decode(body.refresh_token, "refresh")
    acc = db.query(Account).filter_by(username=p["sub"], active=True).first()
    if not acc: raise HTTPException(401, "Account disabled")
    return issue_pair(acc)

@app.get(f"{API}/auth/me")
def me(acc: Account = Any):
    return {"username": acc.username, "role": acc.role}

# ---------------------------------------------------------------- events
@app.post(f"{API}/events", status_code=202)
def ingest_one(item: eng.EventIn, actor: str = Depends(ingest_actor), db: Session = Depends(get_db)):
    r = eng.ingest(db, [item], actor); return r

class Batch(BaseModel):
    events: list[eng.EventIn] = Field(max_length=5000)

@app.post(f"{API}/events/batch", status_code=202)
def ingest_batch(body: Batch, actor: str = Depends(ingest_actor), db: Session = Depends(get_db)):
    return eng.ingest(db, body.events, actor)

@app.get(f"{API}/events")
def search_events(user: str | None = None, source: str | None = None, event_type: str | None = None, q: str | None = None,
                  severity: str | None = None, since: datetime | None = None, until: datetime | None = None,
                  limit: int = Query(100, le=1000), offset: int = 0, order: Literal["new", "old"] = "new",
                  db: Session = Depends(get_db), acc: Account = Any):
    qq = db.query(Event, User.username, Device.name).join(User, User.id == Event.user_id).outerjoin(Device, Device.id == Event.device_id)
    if user: qq = qq.filter(User.username.ilike(f"%{user}%"))
    if source: qq = qq.filter(Event.source == source)
    if event_type: qq = qq.filter(Event.event_type == event_type)
    if q: qq = qq.filter(or_(Event.resource.ilike(f"%{q}%"), Event.ip.ilike(f"%{q}%")))
    if since: qq = qq.filter(Event.ts >= since)
    if until: qq = qq.filter(Event.ts <= until)
    if severity:
        types = {"high": ["bulk_download", "file_copy_usb"], "medium": ["restricted_access", "privilege_use", "after_hours_activity"],
                 "low": ["login_failure", "file_delete"], "info": ["login_success", "logoff", "file_read", "file_write"]}[severity]
        qq = qq.filter(Event.event_type.in_(types))
    total = qq.count()
    rows = qq.order_by(Event.ts.desc() if order == "new" else Event.ts.asc()).offset(offset).limit(limit).all()
    return {"total": total, "items": [eng.event_public(e, un, dn) for e, un, dn in rows]}

@app.post(f"{API}/events/import")
async def import_file(file: UploadFile = File(...), actor: Account = Depends(require("analyst")), db: Session = Depends(get_db)):
    """CSV or JSON importer: columns ts,username,event_type,[device,source,resource,action,ip,bytes,success]."""
    data = (await file.read()).decode("utf-8", "ignore")
    import json
    rows = json.loads(data) if file.filename.endswith(".json") else list(csv.DictReader(io.StringIO(data)))
    items, bad = [], 0
    for r in rows[:50000]:
        try:
            r = {k: (v if v != "" else None) for k, v in r.items() if k in eng.EventIn.model_fields}
            r.setdefault("source", "import"); r["source"] = "import"
            if isinstance(r.get("success"), str): r["success"] = r["success"].lower() in ("1", "true", "yes")
            if r.get("bytes") is not None: r["bytes"] = int(float(r["bytes"]))
            items.append(eng.EventIn(**r))
        except Exception: bad += 1
    res = await asyncio.get_running_loop().run_in_executor(None, lambda: eng.ingest(SessionLocal(), items, actor.username))
    with SessionLocal() as d2: eng.audit(d2, actor.username, "import_events", file.filename, {"accepted": res["accepted"], "bad_rows": bad})
    return {"accepted": res["accepted"], "invalid_rows": bad, "rejected_by_source_toggle": res["rejected"]}

# ---------------------------------------------------------------- users / UEBA
def user_row(u: User, half: float = 6.0):
    return {"id": u.id, "username": u.username, "full_name": u.full_name, "role": u.role, "department": u.department, "risk": eng.current_risk(u, half)}

@app.get(f"{API}/users")
def list_users(q: str | None = None, role: str | None = None, department: str | None = None, sort: str = "risk", limit: int = Query(100, le=500),
               db: Session = Depends(get_db), acc: Account = Any):
    qq = db.query(User)
    if q: qq = qq.filter(or_(User.username.ilike(f"%{q}%"), User.full_name.ilike(f"%{q}%")))
    if role: qq = qq.filter(User.role == role)
    if department: qq = qq.filter(User.department == department)
    rows = [user_row(u) for u in qq.all()]
    rows.sort(key=lambda r: -r["risk"] if sort == "risk" else r["username"])
    return rows[:limit]

def _hist_filter(db, uid, since):
    return db.query(Event).filter(Event.user_id == uid, Event.ts >= since)

@app.get(f"{API}/users/{{uid}}/profile")
def profile(uid: int, db: Session = Depends(get_db), acc: Account = Any):
    u = db.get(User, uid)
    if not u: raise HTTPException(404, "User not found")
    base = eng.get_baseline(db, uid) or {}; peer = eng.get_peer(db, u.role) or {}
    last = db.query(func.max(Event.ts)).filter(Event.user_id == uid).scalar() or utcnow()
    since = last - timedelta(days=30)
    devs = {d.id: d.name for d in db.query(Device).filter(Device.owner_id == uid)}
    evs = _hist_filter(db, uid, since).order_by(Event.ts).all()
    from .features import local
    heat = [[0] * 24 for _ in range(7)]
    hourly: dict[datetime, set] = {}; hourly_mb: dict[datetime, float] = {}
    cur_devs, cur_ips, cur_cty = {}, {}, {}
    cutoff = last - timedelta(hours=48)
    for e in evs:
        lt = local(e.ts); heat[lt.weekday()][lt.hour] += 1
        if e.ts >= cutoff:
            h = e.ts.replace(minute=0, second=0, microsecond=0)
            if e.resource and e.event_type not in ("login_success", "login_failure", "logoff"): hourly.setdefault(h, set()).add(e.resource)
            hourly_mb[h] = hourly_mb.get(h, 0) + (e.bytes or 0) / 1e6
            if e.device_id: cur_devs[e.device_id] = cur_devs.get(e.device_id, 0) + 1
            if e.ip: cur_ips[e.ip] = cur_ips.get(e.ip, 0) + 1
            c = (e.raw or {}).get("country")
            if c: cur_cty[c] = cur_cty.get(c, 0) + 1
    dn = {d.id: d.name for d in db.query(Device).filter(Device.id.in_(cur_devs.keys()))} if cur_devs else {}
    hours = [(cutoff + timedelta(hours=i)).replace(minute=0, second=0, microsecond=0) for i in range(49)]
    series = [{"t": h.isoformat(), "files": len(hourly.get(h, ())), "mb": round(hourly_mb.get(h, 0), 2), "baseline_files": round(base.get("files_mu", 0), 2)} for h in hours]
    risk = [{"t": r.ts.isoformat(), "score": r.score} for r in db.query(RiskScore).filter_by(user_id=uid).order_by(RiskScore.ts.desc()).limit(300)][::-1]
    alerts = [eng.alert_public(a, u) for a in db.query(Alert).filter_by(user_id=uid).order_by(Alert.id.desc()).limit(20)]
    peers = db.query(User).filter_by(role=u.role).all()
    known = set(base.get("devices", []))
    return {"user": user_row(u), "baseline": {k: base.get(k) for k in ("devices", "ips", "countries", "files_mu", "files_sd", "mb_mu", "mb_sd", "restricted_mu", "n_windows", "n_events", "hours")},
            "heatmap": heat, "series": series, "risk_trend": risk, "alerts": alerts, "last_activity": last.isoformat(),
            "current": {"devices": [{"name": dn.get(i, str(i)), "events": c, "known": dn.get(i) in known} for i, c in cur_devs.items()],
                        "ips": [{"ip": ip, "events": c, "known": ip in set(base.get("ips", []))} for ip, c in cur_ips.items()],
                        "countries": [{"country": c, "events": n, "known": c in set(base.get("countries", []))} for c, n in cur_cty.items()]},
            "peer": {"role": u.role, "n": len(peers), "files_mu": peer.get("files_mu"), "mb_mu": peer.get("mb_mu"), "restricted_mu": peer.get("restricted_mu"),
                     "user_files_mu": base.get("files_mu"), "user_mb_mu": base.get("mb_mu"), "user_restricted_mu": base.get("restricted_mu"),
                     "avg_risk": round(sum(eng.current_risk(p) for p in peers) / max(1, len(peers)), 1)},
            "recent_events": [eng.event_public(e, u.username, dn.get(e.device_id)) for e in evs[-40:]][::-1]}

@app.get(f"{API}/users/{{uid}}/risk")
def risk_history(uid: int, limit: int = Query(300, le=2000), db: Session = Depends(get_db), acc: Account = Any):
    rows = db.query(RiskScore).filter_by(user_id=uid).order_by(RiskScore.ts.desc()).limit(limit).all()
    return [{"ts": r.ts.isoformat(), "score": r.score, "components": r.components} for r in rows][::-1]

# ---------------------------------------------------------------- alerts / incidents
STATUSES = ["new", "investigating", "confirmed", "false_positive", "resolved"]
class AlertPatch(BaseModel):
    status: Literal["new", "investigating", "confirmed", "false_positive", "resolved"] | None = None
    assignee: str | None = Field(default=None, max_length=64)
class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=4000)

@app.get(f"{API}/alerts")
def list_alerts(status: str | None = None, severity: str | None = None, assignee: str | None = None, user: str | None = None,
                limit: int = Query(100, le=500), db: Session = Depends(get_db), acc: Account = Any):
    qq = db.query(Alert).join(User, User.id == Alert.user_id)
    if status: qq = qq.filter(Alert.status.in_(status.split(",")))
    if severity: qq = qq.filter(Alert.severity.in_(severity.split(",")))
    if assignee: qq = qq.filter(Alert.assignee == assignee)
    if user: qq = qq.filter(User.username.ilike(f"%{user}%"))
    rows = qq.all()
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    closed = {"resolved": 1, "false_positive": 1}
    rows.sort(key=lambda a: (closed.get(a.status, 0), order[a.severity], -a.risk_score, -a.id))       # prioritised queue
    return [eng.alert_public(a) for a in rows[:limit]]

@app.get(f"{API}/alerts/{{aid}}")
def alert_detail(aid: int, db: Session = Depends(get_db), acc: Account = Any):
    a = db.get(Alert, aid)
    if not a: raise HTTPException(404, "Alert not found")
    d = reports.incident_data(db, aid)
    return {**eng.alert_public(a), "explanation": a.explanation,
            "events": [eng.event_public(e, d["user"].username, d["devices"].get(e.device_id)) for e in d["events"]],
            "notes": [{"id": n.id, "author": n.author, "text": n.text, "ts": n.ts.isoformat()} for n in d["notes"]],
            "allowed_transitions": STATUSES}

@app.patch(f"{API}/alerts/{{aid}}")
def patch_alert(aid: int, body: AlertPatch, acc: Account = Depends(require("analyst")), db: Session = Depends(get_db)):
    a = db.get(Alert, aid)
    if not a: raise HTTPException(404, "Alert not found")
    ch = {}
    if body.status and body.status != a.status:
        ch["status"] = [a.status, body.status]; a.status = body.status
    if body.assignee is not None and body.assignee != a.assignee:
        ch["assignee"] = [a.assignee, body.assignee]; a.assignee = body.assignee or None
    a.updated = utcnow(); db.commit()
    if ch: eng.audit(db, acc.username, "alert_update", f"alert:{aid}", ch)
    hub.publish("alerts", {"type": "alert_updated", "alert": eng.alert_public(a)})
    return eng.alert_public(a)

@app.post(f"{API}/alerts/{{aid}}/notes")
def add_note(aid: int, body: NoteIn, acc: Account = Depends(require("analyst")), db: Session = Depends(get_db)):
    if not db.get(Alert, aid): raise HTTPException(404, "Alert not found")
    n = Note(alert_id=aid, author=acc.username, text=body.text); db.add(n); db.commit()
    eng.audit(db, acc.username, "alert_note", f"alert:{aid}", {"chars": len(body.text)})
    return {"id": n.id, "author": n.author, "text": n.text, "ts": n.ts.isoformat()}

@app.get(f"{API}/incidents")
def incidents(db: Session = Depends(get_db), acc: Account = Any):
    """An incident = an alert that an analyst is working or has confirmed (correlated events already merged per user)."""
    rows = db.query(Alert).filter(Alert.status.in_(["investigating", "confirmed"])).order_by(Alert.updated.desc()).all()
    out = []
    for a in rows:
        n = db.query(AlertEvent).filter_by(alert_id=a.id).count()
        out.append({**eng.alert_public(a), "linked_events": n})
    return out

# ---------------------------------------------------------------- model
@app.get(f"{API}/model/status")
def model_status(db: Session = Depends(get_db), acc: Account = Any):
    runs = db.query(ModelRun).order_by(ModelRun.id.desc()).limit(10).all()
    return {"ready": ml.ready(), "active_version": (ml.STATE["bundle"] or {}).get("version"), "features": ml.FEATURES,
            "runs": [{"id": r.id, "version": r.version, "ts": r.ts.isoformat(), "n_train": r.n_train, "active": r.active,
                      "precision": r.metrics.get("precision"), "recall": r.metrics.get("recall"), "f1": r.metrics.get("f1"), "auc": r.metrics.get("auc")} for r in runs],
            "training": TRAIN["running"]}
@app.get(f"{API}/model/metrics")
def model_metrics(db: Session = Depends(get_db), acc: Account = Any):
    r = db.query(ModelRun).filter_by(active=True).order_by(ModelRun.id.desc()).first()
    if not r: raise HTTPException(404, "No model trained")
    return {"version": r.version, "ts": r.ts.isoformat(), **r.metrics}

TRAIN = {"running": False}
def _train_job(actor: str, contamination: float):
    try:
        with SessionLocal() as db:
            m = ml.train(db, contamination=contamination); eng.reset_caches()
            eng.audit(db, actor, "model_retrain", m["version"], {"f1": m["f1"], "precision": m["precision"], "recall": m["recall"]})
    finally:
        TRAIN["running"] = False
@app.post(f"{API}/model/retrain", status_code=202)
def retrain(contamination: float = Query(0.03, ge=0.001, le=0.2), acc: Account = AdminOnly):
    if TRAIN["running"]: raise HTTPException(409, "Training already running")
    TRAIN["running"] = True
    threading.Thread(target=_train_job, args=(acc.username, contamination), daemon=True).start()
    return {"status": "started"}

# ---------------------------------------------------------------- stats / graph
@app.get(f"{API}/stats")
def stats(db: Session = Depends(get_db), acc: Account = Any):
    cfg = eng.get_settings(db); now = time.time(); utc_now = utcnow()
    epm = sum(1 for t in eng.ARRIVALS if t > now - 60)
    users = db.query(User).filter(User.risk > 0).all()
    ranked = sorted(((eng.current_risk(u), u) for u in users), key=lambda x: -x[0])
    hi = [x for x in ranked if x[0] >= cfg["thresholds"]["medium"]]
    alerts = db.query(Alert).all()
    open_a = [a for a in alerts if a.status in ("new", "investigating")]
    sev = {s: 0 for s in ("critical", "high", "medium", "low")}
    for a in open_a: sev[a.severity] += 1
    since = (utc_now - timedelta(hours=23)).replace(minute=0, second=0, microsecond=0)
    tl = {since + timedelta(hours=i): {s: 0 for s in sev} for i in range(24)}
    for a in alerts:
        k = a.created.replace(minute=0, second=0, microsecond=0)
        if k in tl: tl[k][a.severity] += 1
    det = [a.explanation.get("detect_seconds") for a in alerts if a.explanation and a.explanation.get("detect_seconds") is not None]
    return {"events_per_min": epm, "open_alerts": len(open_a), "high_risk_users": len(hi), "mttd_minutes": round(sum(det) / len(det) / 60, 1) if det else None,
            "total_events": db.query(func.count(Event.id)).scalar(), "total_users": db.query(func.count(User.id)).scalar(), "total_alerts": len(alerts),
            "severity": sev, "timeline": [{"t": k.isoformat(), **v} for k, v in tl.items()],
            "top_users": [{**user_row(u), "risk": r} for r, u in ranked[:8]], "model": (ml.STATE["bundle"] or {}).get("version")}

@app.get(f"{API}/graph")
def graph(db: Session = Depends(get_db), acc: Account = Any):
    """Nodes for the 3D network: departments (hubs) + the riskiest users + their devices."""
    users = db.query(User).all()
    rows = [(eng.current_risk(u), u) for u in users]
    depts: dict[str, dict] = {}
    for r, u in rows:
        d = depts.setdefault(u.department, {"name": u.department, "users": 0, "max_risk": 0.0, "sum": 0.0})
        d["users"] += 1; d["max_risk"] = max(d["max_risk"], r); d["sum"] += r
    for d in depts.values(): d["avg_risk"] = round(d.pop("sum") / d["users"], 1)
    open_ids = {a.user_id for a in db.query(Alert).filter(Alert.status.in_(["new", "investigating", "confirmed"]))}
    top = sorted(rows, key=lambda x: -x[0])[:24]
    pick = {u.id for _, u in top} | open_ids
    nodes = [{"id": u.id, "username": u.username, "department": u.department, "role": u.role, "risk": r, "alert": u.id in open_ids} for r, u in rows if u.id in pick]
    nodes = [n for n in nodes][:48]
    return {"departments": list(depts.values()), "users": nodes}

# ---------------------------------------------------------------- audit / rules / settings / admin users
@app.get(f"{API}/audit-log")
def audit_log(limit: int = Query(200, le=1000), action: str | None = None, db: Session = Depends(get_db), acc: Account = Depends(require("analyst"))):
    qq = db.query(AuditLog)
    if action: qq = qq.filter(AuditLog.action == action)
    return {"items": [{"id": a.id, "ts": a.ts.isoformat(), "actor": a.actor, "action": a.action, "target": a.target, "detail": a.detail, "hash": a.hash[:16]}
                      for a in qq.order_by(AuditLog.id.desc()).limit(limit)], "integrity": eng.verify_audit(db)}

class RulePatch(BaseModel):
    enabled: bool | None = None; points: float | None = Field(default=None, ge=0, le=60); params: dict | None = None

@app.get(f"{API}/rules")
def get_rules(db: Session = Depends(get_db), acc: Account = Any):
    return eng.get_rules(db)

@app.put(f"{API}/rules/{{rid}}")
def put_rule(rid: str, body: RulePatch, acc: Account = AdminOnly, db: Session = Depends(get_db)):
    r = db.get(Rule, rid)
    if not r: raise HTTPException(404, "Rule not found")
    before = {"enabled": r.enabled, "points": r.points, "params": r.params}
    if body.enabled is not None: r.enabled = body.enabled
    if body.points is not None: r.points = body.points
    if body.params is not None:
        if not all(isinstance(v, (int, float)) for v in body.params.values()): raise HTTPException(422, "params must be numeric")
        r.params = body.params
    db.commit(); eng.invalidate_rules()
    eng.audit(db, acc.username, "rule_change", rid, {"before": before, "after": {"enabled": r.enabled, "points": r.points, "params": r.params}})
    return {"ok": True}

@app.get(f"{API}/settings")
def get_settings(db: Session = Depends(get_db), acc: Account = Any):
    return eng.get_settings(db)

class SettingsIn(BaseModel):
    thresholds: dict[str, float] | None = None; cooldown_minutes: int | None = Field(default=None, ge=0, le=1440)
    retention_days: int | None = Field(default=None, ge=1, le=3650); sources: dict[str, bool] | None = None

@app.put(f"{API}/settings")
def put_settings(body: SettingsIn, acc: Account = AdminOnly, db: Session = Depends(get_db)):
    cfg = dict(eng.get_settings(db))
    if body.thresholds:
        t = {**cfg["thresholds"], **body.thresholds}
        if not (t["low"] < t["medium"] < t["high"] < t["critical"] <= 100): raise HTTPException(422, "thresholds must satisfy low < medium < high < critical <= 100")
        cfg["thresholds"] = t
    if body.cooldown_minutes is not None: cfg["cooldown_minutes"] = body.cooldown_minutes
    if body.retention_days is not None: cfg["retention_days"] = body.retention_days
    if body.sources: cfg["sources"] = {**cfg["sources"], **body.sources}
    eng.save_settings(db, cfg); eng.audit(db, acc.username, "settings_change", None, body.model_dump(exclude_none=True))
    return cfg

@app.post(f"{API}/settings/apply-retention")
def apply_retention(acc: Account = AdminOnly, db: Session = Depends(get_db)):
    days = eng.get_settings(db)["retention_days"]; cutoff = utcnow() - timedelta(days=days)
    linked = db.query(AlertEvent.event_id)
    n = db.query(Event).filter(Event.ts < cutoff, ~Event.id.in_(linked)).delete(synchronize_session=False); db.commit()
    eng.audit(db, acc.username, "retention_purge", None, {"deleted": n, "older_than_days": days})
    return {"deleted": n}

class AccountIn(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$"); password: str = Field(min_length=8, max_length=128)
    role: Literal["admin", "analyst", "viewer"]
class AccountPatch(BaseModel):
    role: Literal["admin", "analyst", "viewer"] | None = None; active: bool | None = None; password: str | None = Field(default=None, min_length=8, max_length=128)

@app.get(f"{API}/admin/accounts")
def accounts(acc: Account = AdminOnly, db: Session = Depends(get_db)):
    return [{"id": a.id, "username": a.username, "role": a.role, "active": a.active} for a in db.query(Account).order_by(Account.id)]
@app.post(f"{API}/admin/accounts", status_code=201)
def create_account(body: AccountIn, acc: Account = AdminOnly, db: Session = Depends(get_db)):
    if db.query(Account).filter_by(username=body.username).first(): raise HTTPException(409, "Username exists")
    db.add(Account(username=body.username, password_hash=hash_pw(body.password), role=body.role)); db.commit()
    eng.audit(db, acc.username, "account_create", body.username, {"role": body.role}); return {"ok": True}
@app.patch(f"{API}/admin/accounts/{{aid}}")
def patch_account(aid: int, body: AccountPatch, acc: Account = AdminOnly, db: Session = Depends(get_db)):
    a = db.get(Account, aid)
    if not a: raise HTTPException(404, "Not found")
    if a.id == acc.id and (body.active is False or (body.role and body.role != "admin")): raise HTTPException(400, "You cannot demote or disable yourself")
    if body.role: a.role = body.role
    if body.active is not None: a.active = body.active
    if body.password: a.password_hash = hash_pw(body.password)
    db.commit(); eng.audit(db, acc.username, "account_update", a.username, body.model_dump(exclude_none=True, exclude={"password"})); return {"ok": True}

# ---------------------------------------------------------------- reports
@app.get(f"{API}/reports/incident/{{aid}}.{{fmt}}")
def report_incident(aid: int, fmt: Literal["pdf", "csv"], acc: Account = Depends(require("analyst")), db: Session = Depends(get_db)):
    d = reports.incident_data(db, aid)
    if not d: raise HTTPException(404, "Alert not found")
    eng.audit(db, acc.username, "report_export", f"alert:{aid}", {"format": fmt})
    if fmt == "pdf": return Response(reports.incident_pdf(d, acc.username), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="incident_{aid}.pdf"'})
    return Response(reports.incident_csv(d), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="incident_{aid}.csv"'})

@app.get(f"{API}/reports/weekly")
def weekly(db: Session = Depends(get_db), acc: Account = Any): return reports.weekly_summary(db)
@app.get(f"{API}/reports/weekly.csv")
def weekly_csv(acc: Account = Depends(require("analyst")), db: Session = Depends(get_db)):
    eng.audit(db, acc.username, "report_export", "weekly", {"format": "csv"})
    return Response(reports.weekly_csv(reports.weekly_summary(db)), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="weekly_summary.csv"'})

# ---------------------------------------------------------------- simulation / demo
class SimIn(BaseModel):
    scenario: Literal["credential_stuffing", "bulk_download", "privilege_abuse", "usb_exfiltration", "slow_and_low", "compromised_account"]
    username: str | None = Field(default=None, max_length=64)

@app.post(f"{API}/simulate/scenario", status_code=202)
def simulate(body: SimIn, acc: Account = Depends(require("analyst"))):
    threading.Thread(target=seed.run_scenario, args=(body.scenario, body.username, acc.username), daemon=True).start()
    return {"status": "started", "scenario": body.scenario}

@app.post(f"{API}/simulate/demo", status_code=202)
def start_demo(pace: float = Query(2.0, ge=0.1, le=10), acc: Account = Depends(require("analyst"))):
    if seed.DEMO["running"]: raise HTTPException(409, "Demo already running")
    threading.Thread(target=seed.run_demo, args=(pace, acc.username), daemon=True).start()
    return {"status": "started"}

@app.get(f"{API}/simulate/demo")
def demo_status(acc: Account = Any): return seed.DEMO

@app.get(f"{API}/public-stats")
def public_stats(db: Session = Depends(get_db)):
    """Aggregate, non-sensitive counters for the public landing page."""
    r = db.query(ModelRun).filter_by(active=True).first()
    return {"events": db.query(func.count(Event.id)).scalar(), "users": db.query(func.count(User.id)).scalar(), "alerts": db.query(func.count(Alert.id)).scalar(),
            "f1": (r.metrics.get("f1") if r else None), "rules": db.query(func.count(Rule.id)).scalar()}

@app.get("/api/health")
def health(): return {"status": "ok", "model_ready": ml.ready()}

# ---------------------------------------------------------------- websockets
async def _ws(ws: WebSocket, ch: str, token: str | None):
    try:
        p = decode(token or "")
    except HTTPException:
        await ws.close(code=4401); return
    await hub.connect(ch, ws)
    try:
        while True: await ws.receive_text()
    except (WebSocketDisconnect, Exception):
        hub.drop(ch, ws)

@app.websocket("/ws/events")
async def ws_events(ws: WebSocket, token: str | None = None): await _ws(ws, "events", token)
@app.websocket("/ws/alerts")
async def ws_alerts(ws: WebSocket, token: str | None = None): await _ws(ws, "alerts", token)

# ---------------------------------------------------------------- serve built frontend (single-process demo mode)
if FRONTEND_DIST.exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")
    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        if full_path.startswith(("api/", "ws/")): raise HTTPException(404)
        f = FRONTEND_DIST / full_path
        return FileResponse(f if f.is_file() else FRONTEND_DIST / "index.html")
