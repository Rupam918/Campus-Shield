"""Synthetic campus population + insider-threat scenario generator.
All output is plain event dicts that go through the SAME ingest pipeline as real collector data."""
from __future__ import annotations
import random
from datetime import datetime, timedelta
from .config import LOCAL_OFFSET_MIN
from .timeutil import utcnow

DEPTS = ["CSE", "ECE", "ME", "CIVIL", "BBA"]
STAFF_DEPTS = ["Registrar", "Finance", "IT Services", "Library", "HR"]
FIRST = "Aarav Vivaan Aditya Arjun Sai Krishna Ishaan Rohan Karan Dev Ananya Diya Isha Kavya Meera Neha Priya Riya Sara Tara Vikram Nikhil Siddharth Pooja Sneha Manish Suresh Lakshmi Anil".split()
LAST = "Sharma Verma Iyer Nair Reddy Gupta Singh Patel Khan Das Mehta Joshi Kulkarni Rao Banerjee Chopra Menon Bose".split()
FOREIGN = [("RO", "89.37.{}.{}"), ("NG", "41.58.{}.{}"), ("RU", "95.161.{}.{}"), ("BR", "177.12.{}.{}"), ("VN", "113.190.{}.{}")]
SCENARIOS = ["credential_stuffing", "bulk_download", "privilege_abuse", "usb_exfiltration", "slow_and_low", "compromised_account"]

def utc(local_dt: datetime) -> datetime:
    return local_dt - timedelta(minutes=LOCAL_OFFSET_MIN)

def recent_local(hour: int, minute: int = 0, min_ago_min: int = 25, now: datetime | None = None) -> datetime:
    """Most recent past occurrence (UTC) of a local wall-clock time that is at least `min_ago_min` minutes ago."""
    now = now or utcnow()
    ln = now + timedelta(minutes=LOCAL_OFFSET_MIN)
    cand = ln.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if cand > ln - timedelta(minutes=min_ago_min): cand -= timedelta(days=1)
    return utc(cand)

def build_population(n_students=200, n_faculty=30, n_admin=10, seed=7):
    rnd = random.Random(seed); users = []
    def nm(): return f"{rnd.choice(FIRST)} {rnd.choice(LAST)}"
    users.append({"username": "rahul.cse", "full_name": "Rahul Sharma", "role": "student", "department": "CSE", "profile": "day"})
    for i in range(n_students - 1):
        users.append({"username": f"stu{i+1:03d}", "full_name": nm(), "role": "student", "department": rnd.choice(DEPTS),
                      "profile": "night" if rnd.random() < 0.10 else "day"})
    for i in range(n_faculty):
        users.append({"username": f"fac{i+1:03d}", "full_name": "Dr. " + nm(), "role": "faculty", "department": rnd.choice(DEPTS), "profile": "day"})
    for i in range(n_admin):
        users.append({"username": f"adm{i+1:03d}", "full_name": nm(), "role": "admin_staff", "department": STAFF_DEPTS[i % len(STAFF_DEPTS)], "profile": "day"})
    for k, u in enumerate(users):
        r = random.Random(f"{seed}-{u['username']}")
        u["_sub"] = (k % 12) + 1
        u["_files"] = [f"/shared/{u['department'].lower()}/course{r.randint(1,6)}/file_{r.randint(1,400):03d}.{r.choice(['pdf','docx','pptx','py','xlsx'])}" for _ in range(r.randint(8, 25))]
        u["_restricted"] = [f"/restricted/{r.choice(['exams','records','finance'])}/doc_{r.randint(1,200):03d}.pdf" for _ in range(8)]
        u["_device"] = f"{u['username'].upper()}-LAP"
        u["_ip"] = f"10.{20 + DEPTS.index(u['department']) if u['department'] in DEPTS else 50}.{u['_sub']}.{r.randint(10, 250)}"
        u["_work"] = {"student": (9, 16), "faculty": (8, 17), "admin_staff": (9, 18)}[u["role"]]
        if u["profile"] == "night": u["_work"] = (17, 23)
        if u["username"] == "rahul.cse": u["_work"] = (9, 16)
        u["_rate"] = {"student": r.randint(4, 10), "faculty": r.randint(6, 14), "admin_staff": r.randint(10, 22)}[u["role"]]
        u["_rest_rate"] = {"student": 0.0, "faculty": 0.12, "admin_staff": 0.3}[u["role"]]
    return users

def ev(ts, u, etype, resource=None, bytes_=0, success=True, ip=None, device=None, label="normal", source="simulator", action=None, **raw):
    return {"ts": ts, "username": u["username"], "device": device or u["_device"], "source": source, "event_type": etype,
            "resource": resource, "action": action, "ip": ip or u["_ip"], "bytes": int(bytes_), "success": success,
            "raw": {"label": label, "country": raw.pop("country", u.get("home_country", "IN")), **raw}}

def normal_day(u, day_local: datetime, rnd: random.Random) -> list[dict]:
    """One working day of routine behaviour for a user (day_local = local midnight)."""
    out = []
    wd = day_local.weekday()
    if wd >= 5 and rnd.random() > 0.2: return out
    a, b = u["_work"]
    start = day_local + timedelta(hours=a, minutes=rnd.randint(-20, 40))
    end = day_local + timedelta(hours=b, minutes=rnd.randint(-30, 20))
    if wd >= 5: end = start + timedelta(minutes=rnd.randint(20, 60))
    dev = u["_device"] if rnd.random() > 0.12 else f"LAB-PC-{u['_sub']:02d}"
    if rnd.random() < 0.04:
        for k in range(rnd.randint(1, 2)):
            out.append(ev(utc(start - timedelta(seconds=40 - k * 15)), u, "login_failure", success=False, device=dev, action="logon"))
    out.append(ev(utc(start), u, "login_success", device=dev, action="logon"))
    n = max(2, int(rnd.gauss(u["_rate"], 2)) if wd < 5 else rnd.randint(1, 3))
    span = max(1, int((end - start).total_seconds()))
    times = sorted(start + timedelta(seconds=rnd.randint(60, span)) for _ in range(n))
    for t in times:
        x = rnd.random()
        if x < u["_rest_rate"]:
            out.append(ev(utc(t), u, "restricted_access", rnd.choice(u["_restricted"]), rnd.randint(20_000, 400_000), device=dev, action="read"))
        elif x < 0.65:
            out.append(ev(utc(t), u, "file_read", rnd.choice(u["_files"]), rnd.randint(8_000, 600_000), device=dev, action="read"))
        elif x < 0.90:
            out.append(ev(utc(t), u, "file_write", rnd.choice(u["_files"]), rnd.randint(5_000, 250_000), device=dev, action="write"))
        elif x < 0.95 and u["role"] == "student":
            out.append(ev(utc(t), u, "file_read", rnd.choice(u["_files"]), rnd.randint(4_000_000, 25_000_000), device=dev, action="download"))
        elif x < 0.97:
            out.append(ev(utc(t), u, "file_delete", rnd.choice(u["_files"]), 0, device=dev, action="delete"))
        elif u["department"] == "IT Services" and u["role"] == "admin_staff":
            out.append(ev(utc(t), u, "privilege_use", "sudo/admin-console", 0, device=dev, action="elevate"))
        else:
            out.append(ev(utc(t), u, "file_read", rnd.choice(u["_files"]), rnd.randint(8_000, 300_000), device=dev, action="read"))
    out.append(ev(utc(end), u, "logoff", device=dev, action="logoff"))
    return out

def history(users, days: int, end_utc: datetime, seed=11) -> list[dict]:
    rnd = random.Random(seed); evs = []
    end_local = end_utc + timedelta(minutes=LOCAL_OFFSET_MIN)
    day0 = end_local.replace(hour=0, minute=0, second=0, microsecond=0)
    for u in users:
        r = random.Random(f"{seed}-{u['username']}")
        for d in range(days, 0, -1):
            evs += normal_day(u, day0 - timedelta(days=d), r)
    return evs

# ------------------------- attack scenarios (all events labelled) -------------------------
def scenario(name: str, u: dict, t0: datetime, rnd: random.Random | None = None) -> list[dict]:
    rnd = rnd or random.Random()
    L = name; out = []
    def t(s): return t0 + timedelta(seconds=s)
    if name == "credential_stuffing":
        cty, ipf = rnd.choice(FOREIGN); ip = ipf.format(rnd.randint(1, 250), rnd.randint(1, 250))
        for i in range(rnd.randint(12, 25)):
            out.append(ev(t(i * rnd.randint(8, 20)), u, "login_failure", success=False, ip=ip, device="UNKNOWN-HOST", label=L, country=cty, action="logon"))
        s = 400
        out.append(ev(t(s), u, "login_success", ip=ip, device="UNKNOWN-HOST", label=L, country=cty, action="logon"))
        for i in range(rnd.randint(6, 12)):
            out.append(ev(t(s + 20 + i * 15), u, "restricted_access", rnd.choice(u["_restricted"]), rnd.randint(50_000, 900_000), ip=ip, device="UNKNOWN-HOST", label=L, country=cty, action="read"))
    elif name == "bulk_download":
        out.append(ev(t(0), u, "login_success", label=L, action="logon"))
        n = rnd.randint(35, 60)
        for i in range(n):
            out.append(ev(t(30 + i * 6), u, "restricted_access", f"/restricted/{rnd.choice(['exams','records','finance'])}/bulk_{rnd.randint(1,900):03d}.pdf", rnd.randint(200_000, 2_000_000), label=L, action="read"))
        out.append(ev(t(30 + n * 6 + 20), u, "bulk_download", "/restricted/archive_export.zip", rnd.randint(300_000_000, 900_000_000), label=L, action="download"))
        out.append(ev(t(30 + n * 6 + 90), u, "logoff", label=L, action="logoff"))
    elif name == "privilege_abuse":
        out.append(ev(t(0), u, "login_success", label=L, action="logon"))
        for i in range(rnd.randint(9, 15)):
            out.append(ev(t(40 + i * 25), u, "privilege_use", rnd.choice(["sudo/admin-console", "grant_role", "registry_edit", "shadow_read"]), 0, label=L, action="elevate"))
        for i in range(rnd.randint(12, 20)):
            out.append(ev(t(450 + i * 12), u, "restricted_access", f"/restricted/records/student_{rnd.randint(1,900):03d}.pdf", rnd.randint(40_000, 500_000), label=L, action="read"))
        for i in range(rnd.randint(4, 8)):
            out.append(ev(t(700 + i * 9), u, "file_delete", f"/restricted/logs/audit_{i}.log", 0, label=L, action="delete"))
    elif name == "usb_exfiltration":
        out.append(ev(t(0), u, "login_success", label=L, action="logon"))
        for i in range(rnd.randint(6, 12)):
            out.append(ev(t(60 + i * 40), u, "file_copy_usb", f"/restricted/research/proj_{i}.zip", rnd.randint(80_000_000, 250_000_000), label=L, action="copy", usb="E:"))
        out.append(ev(t(900), u, "bulk_download", "ext://upload.anonfile.example/dump.7z", rnd.randint(100_000_000, 400_000_000), label=L, action="upload", dest_ip="185.220.101.%d" % rnd.randint(2, 250)))
    elif name == "compromised_account":
        cty, ipf = rnd.choice(FOREIGN); ip = ipf.format(rnd.randint(1, 250), rnd.randint(1, 250))
        out.append(ev(t(0), u, "login_success", ip=ip, device=f"UNKNOWN-{rnd.randint(1000,9999)}", label=L, country=cty, action="logon"))
        dev = out[0]["device"]
        for i in range(rnd.randint(10, 20)):
            et = "restricted_access" if i % 2 == 0 else "file_read"
            out.append(ev(t(30 + i * 20), u, et, rnd.choice(u["_restricted"] if et == "restricted_access" else u["_files"]), rnd.randint(60_000, 1_200_000), ip=ip, device=dev, label=L, country=cty, action="read"))
    elif name == "slow_and_low":
        # ten days of gradually growing restricted access + volume (drift away from baseline)
        for d in range(10):
            day = t0 + timedelta(days=d)
            k = 1 + d                                  # 1..10 extra restricted reads per day
            for i in range(k):
                lab = L if d >= 4 else "normal"        # only label once drift is clearly beyond baseline
                out.append(ev(day + timedelta(minutes=rnd.randint(0, 120) + i * 3), u, "restricted_access", f"/restricted/records/slow_{rnd.randint(1,900):03d}.pdf", rnd.randint(300_000, 2_000_000) * (1 + d // 2), label=lab, action="read"))
    return sorted(out, key=lambda e: e["ts"])

def pick_user(users: list[dict], name: str, rnd: random.Random) -> dict:
    pool = {"privilege_abuse": [u for u in users if u["role"] != "student"]}.get(name) or [u for u in users if u["username"] != "rahul.cse"]
    return rnd.choice(pool)

def history_scenarios(users, end_utc: datetime, days: int, per_type: int = 7, seed=3) -> list[dict]:
    rnd = random.Random(seed); out = []
    for name in SCENARIOS:
        for _ in range(per_type):
            u = pick_user(users, name, rnd)
            day = rnd.randint(2, days - 2) if name != "slow_and_low" else rnd.randint(1, max(1, days - 11))
            base = end_utc - timedelta(days=day)
            hour = rnd.choice([1, 2, 3, 22, 23]) if name in ("bulk_download", "compromised_account") else rnd.randint(9, 18)
            start = base.replace(hour=0, minute=0, second=0) + timedelta(hours=hour) - timedelta(minutes=LOCAL_OFFSET_MIN) + timedelta(minutes=rnd.randint(0, 50))
            out += scenario(name, u, start, rnd)
    return [e for e in out if e["ts"] < end_utc]

# ------------------------- The Rahul demo story -------------------------
def rahul_demo_steps(u: dict, now: datetime | None = None) -> list[tuple[str, list[dict]]]:
    """Returns [(narration, events)] - each step is ingested live with a pause so the UI shows risk climbing."""
    day = recent_local(23, 40, min_ago_min=20, now=now)               # last 23:40 local that is >= 20 min ago
    morning = day.replace(hour=0, minute=0) + timedelta(hours=0)       # placeholder, recomputed below
    ln = day + timedelta(minutes=LOCAL_OFFSET_MIN)
    m = utc(ln.replace(hour=9, minute=12, second=0))
    dev = "KALI-LAPTOP-4821"; ip = "10.66.9.141"
    steps: list[tuple[str, list[dict]]] = []
    steps.append(("09:12 - Rahul's normal morning: logs in from his own laptop and reads course files", [
        ev(m, u, "login_success", action="logon", source="demo"),
        ev(m + timedelta(minutes=14), u, "file_read", "/shared/cse/course2/file_101.pdf", 220_000, action="read", source="demo"),
        ev(m + timedelta(minutes=31), u, "file_write", "/shared/cse/course2/file_117.py", 18_000, action="write", source="demo"),
        ev(m + timedelta(minutes=55), u, "file_read", "/shared/cse/course4/file_233.docx", 140_000, action="read", source="demo")]))
    steps.append(("23:40 - the account logs in from a NEW device (unrecognised laptop, new IP)", [
        ev(day, u, "login_success", device=dev, ip=ip, action="logon", source="demo", label="demo_attack")]))
    sizes = [3, 5, 9, 12, 14]; done = 0                                   # 43 restricted files in total
    for k, sz in enumerate(sizes):
        base = day + timedelta(minutes=2 + k * 1.5)
        steps.append((f"23:{42+int(k*1.5)} - opening restricted files, burst {k+1}/5 ({sz} files)", [
            ev(base + timedelta(seconds=i * 7), u, "restricted_access", f"/restricted/exams/paper_{done+i+1:03d}.pdf", 600_000 + i * 90_000, device=dev, ip=ip, action="read", source="demo", label="demo_attack") for i in range(sz)]))
        done += sz
    steps.append(("23:52 - a 1.2 GB archive is downloaded", [
        ev(day + timedelta(minutes=12), u, "bulk_download", "/restricted/exams/archive_all_papers.zip", 1_200_000_000, device=dev, ip=ip, action="download", source="demo", label="demo_attack")]))
    return steps
