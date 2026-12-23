"""Isolation-Forest anomaly model: training, evaluation, persistence, scoring, per-feature explanation."""
from __future__ import annotations
import time, joblib, threading
import numpy as np
from datetime import datetime
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_recall_fscore_support, confusion_matrix, roc_auc_score
from sqlalchemy.orm import Session
from .config import MODEL_DIR
from .timeutil import utcnow
from .features import FEATURES, LABELS, make_windows, window_features, compute_baseline, compute_peer
from .models import Event, Device, User, UserBaseline, Setting, ModelRun

_lock = threading.Lock()
STATE: dict = {"bundle": None}

def events_to_dicts(db: Session) -> dict[int, list[dict]]:
    """All events grouped by user id (training input)."""
    devs = {d.id: d.name for d in db.query(Device).all()}
    out: dict[int, list[dict]] = {}
    for e in db.query(Event).order_by(Event.ts).yield_per(5000):
        out.setdefault(e.user_id, []).append(ev_dict(e, devs.get(e.device_id)))
    return out

def ev_dict(e: Event, device: str | None) -> dict:
    raw = e.raw or {}
    return {"id": e.id, "ts": e.ts, "event_type": e.event_type, "resource": e.resource, "ip": e.ip, "bytes": e.bytes or 0,
            "success": e.success, "device": device, "country": raw.get("country"), "dest_ip": raw.get("dest_ip"),
            "label": raw.get("label", "normal")}

def _bundle_path(version): return MODEL_DIR / f"iforest_{version}.joblib"

def _norm(raw_scores, lo, hi):
    return np.clip((raw_scores - lo) / max(hi - lo, 1e-9), 0, 1)

def train(db: Session, contamination: float = 0.03, n_estimators: int = 200, seed: int = 42) -> dict:
    """Learn baselines -> build windows -> fit IF on a 70% split, evaluate on 30% held out using synthetic ground-truth
    labels, then refit on everything and activate. Returns the metrics dict."""
    t0 = time.time()
    by_user = events_to_dicts(db)
    users = {u.id: u for u in db.query(User).all()}
    bases = {uid: compute_baseline(evs) for uid, evs in by_user.items()}
    peers = {}
    for role in {u.role for u in users.values()}:
        peers[role] = compute_peer([bases[uid] for uid in bases if users[uid].role == role])
    X, y, meta = [], [], []
    for uid, evs in by_user.items():
        for end, win in make_windows(evs):
            f = window_features(win, bases[uid], peers.get(users[uid].role))
            X.append([f[k] for k in FEATURES]); meta.append((uid, end))
            y.append(int(any(e["label"] != "normal" for e in win)))
    X = np.array(X, dtype=float); y = np.array(y)
    if len(X) < 50:
        raise ValueError("Not enough data to train (need >= 50 windows)")
    rng = np.random.RandomState(seed); idx = rng.permutation(len(X)); cut = int(0.7 * len(X))
    tr, te = idx[:cut], idx[cut:]
    m_eval = IsolationForest(n_estimators=n_estimators, contamination=contamination, random_state=seed, n_jobs=1).fit(X[tr])
    s_tr = -m_eval.score_samples(X[tr]); lo, hi = np.percentile(s_tr, 98), s_tr.max()
    a_te = _norm(-m_eval.score_samples(X[te]), lo, hi)
    thr = 0.5
    pred = (a_te >= thr).astype(int)
    p, r, f1, _ = precision_recall_fscore_support(y[te], pred, average="binary", zero_division=0)
    cm = confusion_matrix(y[te], pred, labels=[0, 1]).tolist()
    try: auc = float(roc_auc_score(y[te], a_te))
    except ValueError: auc = None
    # threshold sweep (for the Model page chart)
    sweep = []
    for t in np.linspace(0.1, 0.95, 18):
        pr = (a_te >= t).astype(int)
        pp, rr, ff, _ = precision_recall_fscore_support(y[te], pr, average="binary", zero_division=0)
        sweep.append({"threshold": round(float(t), 2), "precision": float(pp), "recall": float(rr), "f1": float(ff)})
    # final model on all data
    model = IsolationForest(n_estimators=n_estimators, contamination=contamination, random_state=seed, n_jobs=1).fit(X)
    s_all = -model.score_samples(X); lo, hi = float(np.percentile(s_all, 98)), float(s_all.max())
    version = utcnow().strftime("v%Y%m%d-%H%M%S")
    medians = np.median(X, axis=0)
    bundle = {"model": model, "lo": lo, "hi": hi, "medians": medians, "stds": X.std(axis=0) + 1e-6, "features": FEATURES, "version": version}
    joblib.dump(bundle, _bundle_path(version))
    metrics = {"precision": float(p), "recall": float(r), "f1": float(f1), "auc": auc, "threshold": thr,
               "confusion": {"tn": cm[0][0], "fp": cm[0][1], "fn": cm[1][0], "tp": cm[1][1]},
               "n_windows": int(len(X)), "n_train": int(len(tr)), "n_test": int(len(te)), "n_positive": int(y.sum()),
               "sweep": sweep, "train_seconds": round(time.time() - t0, 1), "contamination": contamination}
    # persist baselines + peers
    now = utcnow()
    db.query(UserBaseline).delete()
    for uid, b in bases.items():
        db.add(UserBaseline(user_id=uid, data=b, updated=now))
    for role, pr in peers.items():
        s = db.get(Setting, f"peer:{role}")
        if s: s.value = pr
        else: db.add(Setting(key=f"peer:{role}", value=pr))
    db.query(ModelRun).update({"active": False})
    db.add(ModelRun(version=version, n_train=int(len(X)), metrics=metrics, active=True, ts=now))
    db.commit()
    with _lock: STATE["bundle"] = bundle
    return {"version": version, **metrics}

def load_active(db: Session) -> bool:
    run = db.query(ModelRun).filter_by(active=True).order_by(ModelRun.id.desc()).first()
    if not run: return False
    p = _bundle_path(run.version)
    if not p.exists(): return False
    with _lock: STATE["bundle"] = joblib.load(p)
    return True

def ready() -> bool: return STATE["bundle"] is not None

def score(fvec: dict) -> tuple[float, list[dict]]:
    """Return (anomaly 0..1, per-feature contributions sorted desc). Contribution = score drop when the feature is
    replaced by its typical (median) value - a model-agnostic ablation explanation (SHAP-style, no heavy deps)."""
    b = STATE["bundle"]
    if b is None: return 0.0, []
    x = np.array([[fvec[k] for k in FEATURES]], dtype=float)
    rows = np.repeat(x, len(FEATURES) + 1, axis=0)
    for i in range(len(FEATURES)): rows[i + 1, i] = b["medians"][i]
    s = _norm(-b["model"].score_samples(rows), b["lo"], b["hi"])
    base = float(s[0])
    drops = np.maximum(0.0, base - s[1:])
    dev = np.clip((x[0] - b["medians"]) / b["stds"], 0, 20)          # standardised deviation from typical
    wd = drops / drops.sum() if drops.sum() > 0 else np.zeros_like(drops)
    wv = dev / dev.sum() if dev.sum() > 0 else np.zeros_like(dev)
    share = 0.5 * wd + 0.5 * wv                                      # blend ablation + deviation => stable ranking
    contribs = []
    for i in np.argsort(-share)[:5]:
        if share[i] <= 0.02: continue
        contribs.append({"feature": FEATURES[i], "label": LABELS[FEATURES[i]], "value": float(x[0, i]),
                         "typical": float(b["medians"][i]), "share": float(share[i])})
    tot = sum(c["share"] for c in contribs) or 1
    for c in contribs: c["share"] = c["share"] / tot
    return base, contribs
