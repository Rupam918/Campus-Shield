"""Sliding-window feature engineering shared by training, scoring and the rule engine."""
from __future__ import annotations
from datetime import datetime, timedelta
import math
from .config import LOCAL_OFFSET_MIN

FEATURES = ["n_events", "fail_count", "fail_ratio", "offhours_ratio", "new_device", "new_ip", "new_country",
            "distinct_resources", "restricted_count", "restricted_5m", "mb_transferred", "delete_count",
            "usb_count", "burst_5m", "z_files", "z_bytes", "peer_z_files"]

LABELS = {
    "n_events": "event volume", "fail_count": "failed logins", "fail_ratio": "login-failure ratio",
    "offhours_ratio": "off-hours activity", "new_device": "unrecognised device", "new_ip": "unrecognised IP address",
    "new_country": "new login country", "distinct_resources": "distinct files accessed",
    "restricted_count": "restricted-resource accesses", "restricted_5m": "restricted accesses in 5 min",
    "mb_transferred": "data transferred (MB)", "delete_count": "file deletions", "usb_count": "USB copy operations",
    "burst_5m": "event burst in 5 min", "z_files": "file-access deviation vs own baseline",
    "z_bytes": "data-volume deviation vs own baseline", "peer_z_files": "file-access deviation vs peer group"}

OFF_START, OFF_END = 7, 21          # local hours outside [7, 21) count as off-hours

def local(ts: datetime) -> datetime:
    return ts + timedelta(minutes=LOCAL_OFFSET_MIN)

def is_off(ts: datetime) -> bool:
    h = local(ts).hour
    return h < OFF_START or h >= OFF_END

def is_restricted(e: dict) -> bool:
    return e["event_type"] == "restricted_access" or "/restricted" in (e.get("resource") or "")

def is_external(ip: str | None) -> bool:
    return bool(ip) and not (ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172.16.") or ip.startswith("127."))

def _sd(v, floor): return max(v, floor)

def window_features(evs: list[dict], base: dict | None, peer: dict | None) -> dict:
    """evs: events (dicts with ts,event_type,resource,ip,bytes,success,device,country) sorted by ts."""
    n = len(evs)
    base = base or {}; peer = peer or {}
    f = {k: 0.0 for k in FEATURES}
    extra = {"bf_success": 0, "priv_count": 0, "bulk_count": 0, "external_count": 0, "after_hours_count": 0}
    if not n:
        return {**f, **extra}
    logins = [e for e in evs if e["event_type"] in ("login_success", "login_failure")]
    fails = [e for e in evs if e["event_type"] == "login_failure"]
    f["n_events"] = n
    f["fail_count"] = len(fails)
    f["fail_ratio"] = len(fails) / len(logins) if logins else 0.0
    f["offhours_ratio"] = sum(is_off(e["ts"]) for e in evs) / n
    known_dev, known_ip, known_cty = set(base.get("devices", [])), set(base.get("ips", [])), set(base.get("countries", []))
    has_base = base.get("n_windows", 0) >= 5
    f["new_device"] = float(has_base and any(e.get("device") and e["device"] not in known_dev for e in evs))
    f["new_ip"] = float(has_base and any(e.get("ip") and e["ip"] not in known_ip and not is_external(e.get("dest_ip")) for e in evs if e["event_type"].startswith("login")))
    f["new_country"] = float(has_base and any(e.get("country") and e["country"] not in known_cty for e in evs))
    res = {e["resource"] for e in evs if e.get("resource") and e["event_type"].startswith(("file", "restricted", "bulk"))}
    f["distinct_resources"] = len(res)
    f["restricted_count"] = sum(is_restricted(e) for e in evs)
    mb = sum(e.get("bytes") or 0 for e in evs) / 1e6
    f["mb_transferred"] = mb
    f["delete_count"] = sum(e["event_type"] == "file_delete" for e in evs)
    f["usb_count"] = sum(e["event_type"] == "file_copy_usb" for e in evs)
    # 5-minute burst via two pointers
    best = bestr = 0; j = 0
    rflags = [is_restricted(e) for e in evs]
    rc = 0
    for i, e in enumerate(evs):
        rc += rflags[i]
        while (e["ts"] - evs[j]["ts"]).total_seconds() > 300:
            rc -= rflags[j]; j += 1
        best = max(best, i - j + 1); bestr = max(bestr, rc)
    f["burst_5m"] = best; f["restricted_5m"] = bestr
    # z-scores vs own baseline / peer baseline (sd floors keep sparse users from exploding)
    fm, fs = base.get("files_mu", peer.get("files_mu", 3.0)), base.get("files_sd", peer.get("files_sd", 2.0))
    bm, bs = base.get("mb_mu", peer.get("mb_mu", 1.0)), base.get("mb_sd", peer.get("mb_sd", 1.0))
    f["z_files"] = max(-3.0, min(40.0, (f["distinct_resources"] - fm) / _sd(fs, max(1.0, 0.5 * fm))))
    f["z_bytes"] = max(-3.0, min(40.0, (mb - bm) / _sd(bs, max(1.0, 0.5 * bm))))
    pm, ps = peer.get("files_mu", fm), peer.get("files_sd", fs)
    f["peer_z_files"] = max(-3.0, min(40.0, (f["distinct_resources"] - pm) / _sd(ps, max(1.0, 0.5 * pm))))
    # rule-only helpers
    seen_fail = 0
    for e in evs:
        if e["event_type"] == "login_failure": seen_fail += 1
        elif e["event_type"] == "login_success" and seen_fail >= 5: extra["bf_success"] = 1
    extra["priv_count"] = sum(e["event_type"] == "privilege_use" for e in evs)
    extra["bulk_count"] = sum(e["event_type"] == "bulk_download" for e in evs)
    extra["external_count"] = sum(is_external(e.get("dest_ip")) for e in evs)
    extra["after_hours_count"] = sum(e["event_type"] == "after_hours_activity" for e in evs)
    return {**f, **extra}

def make_windows(evs: list[dict], span_min: int = 60):
    """Training windows: for each hour bucket take the trailing span ending at that bucket's last event."""
    import bisect
    evs = sorted(evs, key=lambda e: e["ts"])
    ts = [e["ts"] for e in evs]
    out = []; i = 0
    while i < len(evs):
        bucket = evs[i]["ts"].replace(minute=0, second=0, microsecond=0)
        j = i
        while j + 1 < len(evs) and evs[j + 1]["ts"] < bucket + timedelta(hours=1):
            j += 1
        end = evs[j]["ts"]
        lo = bisect.bisect_left(ts, end - timedelta(minutes=span_min))
        out.append((end, evs[lo:j + 1]))
        i = j + 1
    return out

def _trim_stats(vals: list[float]):
    if not vals: return 0.0, 0.0
    s = sorted(vals); k = max(1, int(len(s) * 0.95)); s = s[:k]      # trim top 5 % (possible attacks)
    mu = sum(s) / len(s); var = sum((x - mu) ** 2 for x in s) / max(1, len(s) - 1)
    return mu, math.sqrt(var)

def compute_baseline(evs: list[dict]) -> dict:
    """Robust per-user behavioural baseline learned from history."""
    wins = make_windows(evs)
    dist = [len({e["resource"] for e in w if e.get("resource") and e["event_type"].startswith(("file", "restricted", "bulk"))}) for _, w in wins]
    mbs = [sum(e.get("bytes") or 0 for e in w) / 1e6 for _, w in wins]
    fm, fs = _trim_stats(dist); bm, bsd = _trim_stats(mbs)
    days = {}
    for key in ("device", "ip", "country"):
        d: dict[str, set] = {}
        cnt: dict[str, int] = {}
        for e in evs:
            v = e.get(key)
            if v:
                d.setdefault(v, set()).add(e["ts"].date()); cnt[v] = cnt.get(v, 0) + 1
        # "known" = seen on >=3 distinct days -> one-off attack days never poison the baseline
        days[key] = sorted(v for v in d if len(d[v]) >= 3)
    hours = [0] * 24
    for e in evs: hours[local(e["ts"]).hour] += 1
    rest = [sum(is_restricted(e) for e in w) for _, w in wins]
    rm, rs = _trim_stats(rest)
    return {"devices": days["device"], "ips": days["ip"], "countries": days["country"], "hours": hours,
            "files_mu": fm, "files_sd": fs, "mb_mu": bm, "mb_sd": bsd, "restricted_mu": rm, "restricted_sd": rs,
            "n_windows": len(wins), "n_events": len(evs)}

def compute_peer(baselines: list[dict]) -> dict:
    ok = [b for b in baselines if b.get("n_windows", 0) >= 5]
    if not ok: return {"files_mu": 3.0, "files_sd": 2.0, "mb_mu": 1.0, "mb_sd": 1.0, "restricted_mu": 0.0, "n": 0}
    m = lambda k: sum(b[k] for b in ok) / len(ok)
    return {"files_mu": m("files_mu"), "files_sd": max(m("files_sd"), 1.0), "mb_mu": m("mb_mu"), "mb_sd": max(m("mb_sd"), 0.5),
            "restricted_mu": m("restricted_mu"), "n": len(ok)}
