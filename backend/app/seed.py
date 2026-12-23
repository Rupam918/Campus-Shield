"""First-run bootstrap: schema, demo accounts, rules, synthetic campus population + 14 days of history, model training."""
import os, random, time, threading
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from . import ml, simulation as sim
from .config import SEED_USERS, HISTORY_DAYS, LOCAL_OFFSET_MIN
from .db import Base, engine, SessionLocal
from .models import Account, User, Event, Alert, AlertEvent, AuditLog, RiskScore
from .security import hash_pw
from .engine import seed_rules, bulk_insert_events, audit, reset_caches, ingest, EventIn, score_user, window_events
from .timeutil import utcnow

# Set ADMIN_PASSWORD on public deployments; the default is for local demos only.
DEMO_ACCOUNTS = [("admin", os.getenv("ADMIN_PASSWORD") or "Admin@123", "admin"), ("analyst", "Analyst@123", "analyst"), ("viewer", "Viewer@123", "viewer")]

def init_db():
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        for u, p, r in DEMO_ACCOUNTS:
            if not db.query(Account).filter_by(username=u).first():
                db.add(Account(username=u, password_hash=hash_pw(p), role=r))
        db.commit(); seed_rules(db)

def local_midnight_utc(now: datetime) -> datetime:
    ln = now + timedelta(minutes=LOCAL_OFFSET_MIN)
    return ln.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(minutes=LOCAL_OFFSET_MIN)

def seed_population(db: Session, log=print):
    ns, nf, na = SEED_USERS
    users = sim.build_population(ns, nf, na)
    for u in users:
        db.add(User(username=u["username"], full_name=u["full_name"], role=u["role"], department=u["department"]))
    db.commit()
    end = local_midnight_utc(utcnow())
    t0 = time.time()
    evs = sim.history(users, HISTORY_DAYS, end) + sim.history_scenarios(users, end, HISTORY_DAYS)
    log(f"[seed] generated {len(evs):,} events for {len(users)} users in {time.time()-t0:.1f}s")
    bulk_insert_events(db, evs)
    log(f"[seed] inserted events in {time.time()-t0:.1f}s")

def bootstrap(log=print):
    init_db()
    with SessionLocal() as db:
        if db.query(User).count() == 0:
            seed_population(db, log)
        if not ml.load_active(db):
            log("[seed] training Isolation Forest ...")
            m = ml.train(db)
            log(f"[seed] model {m['version']} P={m['precision']:.2f} R={m['recall']:.2f} F1={m['f1']:.2f} AUC={m['auc']}")
        reset_caches()
        if db.query(Alert).count() == 0:
            populate_recent_alerts(db, log)
        if db.query(AuditLog).count() == 0:
            audit(db, "system", "bootstrap", None, {"users": db.query(User).count()})

def populate_recent_alerts(db: Session, log=print):
    """Run a handful of attack scenarios through the live pipeline so a fresh install has realistic alerts."""
    users = sim.build_population(*SEED_USERS)
    rnd = random.Random(99)
    plan = [("bulk_download", 2, 10), ("credential_stuffing", 14, 20), ("usb_exfiltration", 9, 12), ("compromised_account", 3, 40)]
    for name, h, back in plan:
        u = sim.pick_user(users, name, rnd)
        t0 = sim.recent_local(h, 5, min_ago_min=60) if name != "credential_stuffing" else utcnow() - timedelta(hours=5)
        evs = sim.scenario(name, u, t0, rnd)
        ingest(db, [EventIn(**e) for e in evs], actor="seed")
    log(f"[seed] {db.query(Alert).count()} sample alerts created through the live pipeline")

def reset_rahul(db: Session):
    """Prepare the demo: remove previous demo events/alerts for Rahul and zero his risk."""
    u = db.query(User).filter_by(username="rahul.cse").first()
    if not u: return None
    ids = [e.id for e in db.query(Event.id).filter(Event.user_id == u.id, Event.source == "demo")]
    if ids:
        db.query(AlertEvent).filter(AlertEvent.event_id.in_(ids)).delete(synchronize_session=False)
        db.query(Event).filter(Event.id.in_(ids)).delete(synchronize_session=False)
    for a in db.query(Alert).filter(Alert.user_id == u.id):      # archive earlier demo runs (also clears the cool-down window)
        if a.status in ("new", "investigating", "confirmed"): a.status = "resolved"
        a.updated = utcnow() - timedelta(days=2)
    db.query(RiskScore).filter(RiskScore.user_id == u.id, RiskScore.ts > utcnow() - timedelta(days=3)).delete()
    u.risk = 0.0; u.risk_updated = None
    db.commit()
    return u

DEMO = {"running": False, "step": 0, "total": 0, "narration": "", "log": []}

def run_demo(pace: float = 2.0, actor: str = "demo"):
    """The Rahul story. Each step goes through ingest() exactly like collector data."""
    if DEMO["running"]: return
    DEMO.update(running=True, step=0, log=[], narration="Preparing demo...")
    try:
        with SessionLocal() as db:
            reset_rahul(db)
            rahul = sim.build_population(*SEED_USERS)[0]
            steps = sim.rahul_demo_steps(rahul)
            DEMO["total"] = len(steps)
            audit(db, actor, "demo_started", "rahul.cse", {})
            for i, (text, evs) in enumerate(steps, 1):
                DEMO.update(step=i, narration=text)
                r = ingest(db, [EventIn(**e) for e in evs], actor=actor)
                res = r["results"][0] if r["results"] else {}
                DEMO["log"].append({"step": i, "text": text, "risk": res.get("risk"), "alert": res.get("alert")})
                time.sleep(pace)
            DEMO["narration"] = "Demo complete - open the Critical alert in the Alerts queue."
            audit(db, actor, "demo_finished", "rahul.cse", {"final_risk": DEMO["log"][-1]["risk"]})
    finally:
        DEMO["running"] = False

def run_scenario(name: str, username: str | None, actor: str, pace: float = 0.3):
    users = sim.build_population(*SEED_USERS); rnd = random.Random()
    with SessionLocal() as db:
        if username:
            u = next((x for x in users if x["username"] == username), None) or sim.pick_user(users, name, rnd)
        else:
            u = sim.pick_user(users, name, rnd)
        night = name in ("bulk_download", "compromised_account")
        t0 = utcnow() - timedelta(days=10) if name == "slow_and_low" else (sim.recent_local(2, 10) if night else sim.recent_local(14, 0))
        evs = sim.scenario(name, u, t0, rnd)
        for i in range(0, len(evs), 8):
            ingest(db, [EventIn(**e) for e in evs[i:i + 8]], actor=actor)
            time.sleep(pace)
        audit(db, actor, "simulate_scenario", u["username"], {"scenario": name, "events": len(evs)})
    return u["username"]
