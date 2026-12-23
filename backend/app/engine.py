"""Ingestion -> normalisation -> features -> ML + rules -> risk -> alerts -> broadcast."""
from __future__ import annotations
import hashlib, json, time, threading
from collections import deque
from datetime import datetime, timedelta
from typing import Literal
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session
from . import ml
from .features import window_features, is_off, local, FEATURES, LABELS, is_external
from .models import (User, Device, Event, UserBaseline, RiskScore, Alert, AlertEvent, AuditLog, Rule, Setting)
from .rules import DEFAULT_RULES, run_rules
from .timeutil import utcnow
from .ws import hub

EVENT_TYPES = ["login_success", "login_failure", "logoff", "file_read", "file_write", "file_delete", "file_copy_usb",
               "privilege_use", "restricted_access", "bulk_download", "after_hours_activity"]
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_SETTINGS = {
    "thresholds": {"critical": 85, "high": 70, "medium": 50, "low": 38},
    "cooldown_minutes": 30, "retention_days": 90, "decay_halflife_hours": 6,
    "sources": {"windows": True, "file_monitor": True, "linux_auth": True, "simulator": True, "import": True, "api": True, "demo": True},
}
ARRIVALS: deque = deque(maxlen=20000)       # wall-clock arrival times -> events/min
_cache: dict = {"base": {}, "peer": {}, "rules": None, "settings": None}
_lock = threading.RLock()

class EventIn(BaseModel):
    ts: datetime | None = None
    username: str = Field(min_length=1, max_length=64)
    device: str | None = Field(default=None, max_length=64)
    source: str = Field(default="api", max_length=24)
    event_type: Literal[tuple(EVENT_TYPES)]  # type: ignore
    resource: str | None = Field(default=None, max_length=256)
    action: str | None = Field(default=None, max_length=32)
    ip: str | None = Field(default=None, max_length=45)
    bytes: int = Field(default=0, ge=0, le=10**12)
    success: bool = True
    raw: dict = {}

    @field_validator("ts")
    @classmethod
    def _naive_utc(cls, v):
        if v is not None and v.tzinfo is not None:
            from datetime import timezone
            v = v.astimezone(timezone.utc).replace(tzinfo=None)
        return v

# ------------------------------------------------------------------ settings / rules / audit
def get_settings(db: Session) -> dict:
    if _cache["settings"] is None:
        s = db.get(Setting, "config")
        cfg = json.loads(json.dumps(DEFAULT_SETTINGS))
        if s: 
            for k, v in s.value.items():
                cfg[k] = {**cfg[k], **v} if isinstance(v, dict) and k in cfg else v
        _cache["settings"] = cfg
    return _cache["settings"]

def save_settings(db: Session, cfg: dict):
    s = db.get(Setting, "config")
    if s: s.value = cfg
    else: db.add(Setting(key="config", value=cfg))
    db.commit(); _cache["settings"] = None

def seed_rules(db: Session):
    for r in DEFAULT_RULES:
        if not db.get(Rule, r["id"]):
            db.add(Rule(id=r["id"], name=r["name"], points=r["points"], mitre=r["mitre"], params=r["params"], enabled=True))
    db.commit()

def get_rules(db: Session) -> list[dict]:
    if _cache["rules"] is None:
        _cache["rules"] = [{"id": r.id, "name": r.name, "enabled": r.enabled, "params": r.params, "points": r.points, "mitre": r.mitre}
                           for r in db.query(Rule).order_by(Rule.id)]
    return _cache["rules"]

def invalidate_rules(): _cache["rules"] = None

def audit(db: Session, actor: str, action: str, target: str | None = None, detail: dict | None = None):
    """Append to the hash-chained audit log (tamper-evident: editing any row breaks every later hash)."""
    with _lock:
        last = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
        prev = last.hash if last else "GENESIS"
        ts = utcnow(); detail = detail or {}
        h = hashlib.sha256(f"{prev}|{ts.isoformat()}|{actor}|{action}|{target}|{json.dumps(detail, sort_keys=True, default=str)}".encode()).hexdigest()
        db.add(AuditLog(ts=ts, actor=actor, action=action, target=target, detail=detail, prev_hash=prev, hash=h))
        db.commit()

def verify_audit(db: Session) -> dict:
    prev = "GENESIS"; n = 0
    for a in db.query(AuditLog).order_by(AuditLog.id):
        h = hashlib.sha256(f"{prev}|{a.ts.isoformat()}|{a.actor}|{a.action}|{a.target}|{json.dumps(a.detail, sort_keys=True, default=str)}".encode()).hexdigest()
        if a.prev_hash != prev or a.hash != h:
            return {"valid": False, "broken_at": a.id, "checked": n}
        prev = a.hash; n += 1
    return {"valid": True, "checked": n}

# ------------------------------------------------------------------ baselines
def get_baseline(db: Session, uid: int) -> dict | None:
    if uid not in _cache["base"]:
        b = db.get(UserBaseline, uid)
        _cache["base"][uid] = b.data if b else None
    return _cache["base"][uid]

def get_peer(db: Session, role: str) -> dict | None:
    if role not in _cache["peer"]:
        s = db.get(Setting, f"peer:{role}")
        _cache["peer"][role] = s.value if s else None
    return _cache["peer"][role]

def reset_caches():
    _cache.update({"base": {}, "peer": {}, "rules": None, "settings": None})

def _update_baseline(db: Session, uid: int, f: dict, at: datetime, alpha: float = 0.03):
    """Incremental (EMA) update, only from windows judged benign so attackers can't teach the model."""
    b = get_baseline(db, uid)
    if not b: return
    for mu, sd, val in (("files_mu", "files_sd", f["distinct_resources"]), ("mb_mu", "mb_sd", f["mb_transferred"])):
        d = val - b[mu]; b[mu] += alpha * d; b[sd] = max(0.5, (1 - alpha) * b[sd] + alpha * abs(d))
    b["hours"][local(at).hour] += f["n_events"]; b["n_events"] += f["n_events"]
    row = db.get(UserBaseline, uid)
    if row:
        row.data = dict(b); row.updated = utcnow()

# ------------------------------------------------------------------ ingestion
def _resolve_user(db: Session, cache: dict, username: str) -> User:
    u = cache.get(username) or db.query(User).filter_by(username=username).first()
    if not u:
        u = User(username=username, full_name=username, role="student", department="Unassigned")
        db.add(u); db.flush()
    cache[username] = u
    return u

def _resolve_device(db: Session, cache: dict, name: str | None, owner: int | None) -> int | None:
    if not name: return None
    d = cache.get(name) or db.query(Device).filter_by(name=name).first()
    if not d:
        d = Device(name=name, owner_id=owner); db.add(d); db.flush()
    cache[name] = d
    return d.id

def event_severity(e: Event) -> str:
    t = e.event_type
    if t in ("bulk_download", "file_copy_usb"): return "high"
    if t in ("restricted_access", "privilege_use", "after_hours_activity"): return "medium"
    if t in ("login_failure", "file_delete"): return "low"
    return "info"

def event_public(e: Event, username: str, device: str | None) -> dict:
    return {"severity": event_severity(e), "id": e.id, "ts": e.ts.isoformat(), "user": username, "device": device, "source": e.source, "event_type": e.event_type,
            "resource": e.resource, "action": e.action, "ip": e.ip, "bytes": e.bytes, "success": e.success, "raw": e.raw}

def ingest(db: Session, items: list[EventIn], actor: str = "collector", score: bool = True) -> dict:
    cfg = get_settings(db)
    ucache: dict = {}; dcache: dict = {}; rows = []; rejected = 0
    for it in items:
        if not cfg["sources"].get(it.source, True):
            rejected += 1; continue
        u = _resolve_user(db, ucache, it.username)
        did = _resolve_device(db, dcache, it.device, u.id)
        raw = dict(it.raw or {})
        if it.event_type in ("login_success", "login_failure") and "country" not in raw: raw["country"] = u.home_country
        e = Event(ts=it.ts or utcnow(), user_id=u.id, device_id=did, source=it.source, event_type=it.event_type, resource=it.resource,
                  action=it.action, ip=it.ip, bytes=it.bytes, success=it.success, raw=raw)
        db.add(e); rows.append((e, u, it.device))
    db.flush(); db.commit()
    now = time.time()
    for e, u, dn in rows:
        ARRIVALS.append(now)
        hub.publish("events", {"type": "event", "event": event_public(e, u.username, dn)})
    affected: dict[int, tuple[User, datetime, list[int]]] = {}
    for e, u, _ in rows:
        cur = affected.get(u.id)
        affected[u.id] = (u, max(e.ts, cur[1]) if cur else e.ts, (cur[2] if cur else []) + [e.id])
    results = []
    if score and ml.ready():
        for u, at, ids in affected.values():
            results.append(score_user(db, u, at, ids))
    return {"accepted": len(rows), "rejected": rejected, "scored_users": len(results), "results": results}

# ------------------------------------------------------------------ scoring
def window_events(db: Session, uid: int, at: datetime, minutes: int = 60) -> list[dict]:
    devs: dict[int, str] = {}
    rows = db.query(Event).filter(Event.user_id == uid, Event.ts > at - timedelta(minutes=minutes), Event.ts <= at).order_by(Event.ts).all()
    out = []
    for e in rows:
        if e.device_id and e.device_id not in devs:
            d = db.get(Device, e.device_id); devs[e.device_id] = d.name if d else None
        out.append(ml.ev_dict(e, devs.get(e.device_id)))
    return out

def decay(prev: float, prev_ts: datetime | None, at: datetime, half: float) -> float:
    if not prev_ts or prev <= 0: return 0.0
    dt = max(0.0, (at - prev_ts).total_seconds() / 3600)
    return prev * 0.5 ** (dt / half)

def current_risk(u: User, half: float = 6.0) -> float:
    return round(decay(u.risk, u.risk_updated, utcnow(), half), 1) if u.risk_updated else round(u.risk, 1)

def severity_for(score: float, th: dict) -> str | None:
    for s in ("critical", "high", "medium", "low"):
        if score >= th[s]: return s
    return None

def explain_text(c: dict, base: dict | None, peer: dict | None) -> str:
    f, v, typ = c["feature"], c["value"], c["typical"]
    b = base or {}
    fmt = lambda x: f"{x:.0f}" if abs(x - round(x)) < 0.05 else f"{x:.1f}"
    if f == "distinct_resources": return f"Accessed {fmt(v)} distinct files in the last hour (user baseline: {fmt(b.get('files_mu', typ))})"
    if f == "restricted_count": return f"{fmt(v)} accesses to restricted resources in the last hour (user baseline: {fmt(b.get('restricted_mu', 0))})"
    if f == "restricted_5m": return f"Opened {fmt(v)} restricted files within a 5-minute span (typical: {fmt(typ)})"
    if f == "mb_transferred": return f"Transferred {fmt(v)} MB of data in the last hour (user baseline: {fmt(b.get('mb_mu', typ))} MB)"
    if f == "offhours_ratio": return f"{v*100:.0f}% of activity happened outside normal hours (typical: {typ*100:.0f}%)"
    if f == "new_device": return "Activity came from a device never seen in this user's history"
    if f == "new_ip": return "Login from an IP address outside this user's usual network"
    if f == "new_country": return "Login originated from a country this user has never logged in from"
    if f == "fail_count": return f"{fmt(v)} failed logins in the last hour (typical: {fmt(typ)})"
    if f == "fail_ratio": return f"{v*100:.0f}% of login attempts failed"
    if f == "burst_5m": return f"{fmt(v)} events in a 5-minute burst (typical: {fmt(typ)})"
    if f == "usb_count": return f"{fmt(v)} files copied to removable media"
    if f == "delete_count": return f"{fmt(v)} files deleted in the last hour (typical: {fmt(typ)})"
    if f == "z_files": return f"File-access volume is {v:.1f} standard deviations above this user's own baseline"
    if f == "z_bytes": return f"Data volume is {v:.1f} standard deviations above this user's own baseline"
    if f == "peer_z_files": return f"File-access volume is {v:.1f} standard deviations above the peer-group average"
    return f"{c['label']}: {fmt(v)} (typical {fmt(typ)})"

def score_user(db: Session, u: User, at: datetime, new_ids: list[int] | None = None) -> dict:
    cfg = get_settings(db)
    base = get_baseline(db, u.id); peer = get_peer(db, u.role)
    evs = window_events(db, u.id, at)
    f = window_features(evs, base, peer)
    anomaly, contribs = ml.score(f)
    hits = run_rules(get_rules(db), f)
    rule_pts = min(35.0, 0.8 * sum(r["points"] for r in hits))
    peer_norm = min(1.0, max(0.0, f["peer_z_files"]) / 10.0)
    instant = min(100.0, 50.0 * anomaly + rule_pts + 10.0 * peer_norm * anomaly)   # max 95
    prev = decay(u.risk, u.risk_updated, at, cfg["decay_halflife_hours"])
    final = round(max(instant, prev), 1)
    comp = {"anomaly": round(anomaly, 3), "rule_points": rule_pts, "peer": round(peer_norm, 3), "instant": round(instant, 1),
            "decayed_previous": round(prev, 1), "final": final, "window_events": len(evs)}
    u.risk = final; u.risk_updated = at
    db.add(RiskScore(user_id=u.id, ts=at, score=final, components=comp))
    result = {"user": u.username, "risk": final, "components": comp, "rules": [r["id"] for r in hits], "alert": None}
    sev = severity_for(final, cfg["thresholds"])
    if sev:
        result["alert"] = upsert_alert(db, u, sev, final, f, comp, contribs, hits, evs, base, peer, at, cfg)
    elif final < 30:
        _update_baseline(db, u.id, f, at)
    db.commit()
    hub.publish("events", {"type": "risk", "user": u.username, "user_id": u.id, "risk": final, "ts": at.isoformat(), "components": comp})
    return result

def alert_public(a: Alert, u: User | None = None) -> dict:
    u = u or a.user
    return {"id": a.id, "created": a.created.isoformat(), "updated": a.updated.isoformat(), "user_id": a.user_id, "username": u.username,
            "full_name": u.full_name, "department": u.department, "title": a.title, "severity": a.severity, "status": a.status,
            "risk_score": a.risk_score, "assignee": a.assignee, "mitre_tag": a.mitre_tag,
            "summary": (a.explanation or {}).get("summary")}

def upsert_alert(db, u, sev, final, f, comp, contribs, hits, evs, base, peer, at, cfg) -> dict | None:
    reasons = [explain_text(c, base, peer) for c in contribs[:5]]
    for r in hits:                      # rule-based reasons first
        reasons.insert(0, f"Rule hit: {r['name']}")
    reasons = list(dict.fromkeys(reasons))[:8]
    top = (contribs[0]["label"] if contribs else "behavioural deviation")
    title = (hits[0]["name"] if hits else f"Anomalous behaviour: {top}")
    mitre = next((r["mitre"] for r in hits if r.get("mitre")), None)
    first_ts = evs[0]["ts"] if evs else at
    explanation = {"summary": f"{u.full_name} ({u.username}) risk {final:.0f}/100 - " + (reasons[0] if reasons else "behaviour deviates from baseline"),
                   "reasons": reasons, "contributions": contribs, "rules": [{"id": r["id"], "name": r["name"], "points": r["points"], "mitre": r["mitre"]} for r in hits],
                   "components": comp, "features": {k: round(f[k], 2) for k in FEATURES}, "detect_seconds": max(0, (at - first_ts).total_seconds()),
                   "model_version": (ml.STATE["bundle"] or {}).get("version")}
    # de-duplication / correlation: merge into this user's open alert
    open_a = db.query(Alert).filter(Alert.user_id == u.id, Alert.status.in_(["new", "investigating", "confirmed"])).order_by(Alert.id.desc()).first()
    if open_a:
        prev_sev = open_a.severity
        escalated = SEVERITY_ORDER[sev] > SEVERITY_ORDER[prev_sev]
        if final >= open_a.risk_score or escalated:
            open_a.risk_score = max(final, open_a.risk_score)
            open_a.severity = sev if escalated else prev_sev
            old = open_a.explanation or {}
            explanation["detect_seconds"] = old.get("detect_seconds", explanation["detect_seconds"]) if not escalated else explanation["detect_seconds"]
            open_a.explanation = explanation; open_a.title = title if hits or escalated else open_a.title
            open_a.mitre_tag = mitre or open_a.mitre_tag
        open_a.updated = utcnow()
        _link_events(db, open_a.id, evs)
        db.flush()
        pub = alert_public(open_a, u)
        if escalated:
            hub.publish("alerts", {"type": "alert_escalated", "alert": pub, "from": prev_sev})
        else:
            hub.publish("alerts", {"type": "alert_updated", "alert": pub})
        return {"id": open_a.id, "merged": True, "severity": open_a.severity}
    # cool-down: don't re-alert right after a closed alert unless it is worse
    cutoff = utcnow() - timedelta(minutes=cfg["cooldown_minutes"])
    recent = db.query(Alert).filter(Alert.user_id == u.id, Alert.status.in_(["resolved", "false_positive"]), Alert.updated > cutoff).order_by(Alert.id.desc()).first()
    if recent and SEVERITY_ORDER[sev] <= SEVERITY_ORDER[recent.severity] and final < recent.risk_score + 10:
        return {"suppressed": "cooldown"}
    a = Alert(user_id=u.id, title=title, severity=sev, status="new", risk_score=final, explanation=explanation, mitre_tag=mitre, created=utcnow(), updated=utcnow())
    db.add(a); db.flush()
    _link_events(db, a.id, evs); db.flush()
    hub.publish("alerts", {"type": "alert_created", "alert": alert_public(a, u)})
    return {"id": a.id, "merged": False, "severity": sev}

def _link_events(db: Session, alert_id: int, evs: list[dict]):
    have = {x[0] for x in db.query(AlertEvent.event_id).filter_by(alert_id=alert_id)}
    for e in evs[-400:]:
        if e["id"] not in have: db.add(AlertEvent(alert_id=alert_id, event_id=e["id"]))

# ------------------------------------------------------------------ bulk / bootstrap
def bulk_insert_events(db: Session, evs: list[dict]):
    """Fast path for history (no scoring, no websocket) - same normalisation as live ingest."""
    ucache = {u.username: u for u in db.query(User)}; dcache = {d.name: d for d in db.query(Device)}
    rows = []
    for it in evs:
        u = ucache[it["username"]]
        did = None
        dn = it.get("device")
        if dn:
            d = dcache.get(dn)
            if not d: d = Device(name=dn, owner_id=u.id); db.add(d); db.flush(); dcache[dn] = d
            did = d.id
        rows.append({"ts": it["ts"], "user_id": u.id, "device_id": did, "source": it.get("source", "simulator"), "event_type": it["event_type"],
                     "resource": it.get("resource"), "action": it.get("action"), "ip": it.get("ip"), "bytes": it.get("bytes", 0),
                     "success": it.get("success", True), "raw": it.get("raw", {})})
    for i in range(0, len(rows), 5000):
        db.execute(Event.__table__.insert(), rows[i:i + 5000])
    db.commit()
