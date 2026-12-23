"""Linux auth.log tail parser (sshd / sudo / login). Needs read access to /var/log/auth.log (or --file).

  python linux_auth.py --consent --file /var/log/auth.log [--from-start]
"""
import argparse, re, socket, time, os
from datetime import datetime
from common import require_consent, load_config, Sender

DEFAULTS = {"api_url": "http://localhost:8000", "api_key": "collector-dev-key"}
PATTERNS = [
    (re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+)"), "login_success"),
    (re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)"), "login_failure"),
    (re.compile(r"sudo:\s+(\S+) : .*COMMAND=(.*)"), "privilege_use"),
    (re.compile(r"session closed for user (\S+)"), "logoff"),
]
TS = re.compile(r"^(\w{3}\s+\d+\s+\d\d:\d\d:\d\d)|^(\d{4}-\d\d-\d\dT\S+)")

def parse_line(line, year=None):
    """-> dict(event_type, username, ip, resource, ts) or None. Pure function (unit-testable)."""
    for rx, etype in PATTERNS:
        m = rx.search(line)
        if not m: continue
        t = TS.match(line); ts = None
        if t and t.group(2): ts = t.group(2)
        elif t:
            try: ts = datetime.strptime(f"{year or datetime.now().year} {t.group(1)}", "%Y %b %d %H:%M:%S").astimezone().isoformat()
            except ValueError: pass
        g = m.groups()
        return {"event_type": etype, "username": g[0].lower(), "ip": g[1] if etype in ("login_success", "login_failure") else None,
                "resource": g[1] if etype == "privilege_use" else None, "ts": ts}
    return None

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--consent", action="store_true"); ap.add_argument("--config"); ap.add_argument("--file", default="/var/log/auth.log")
    ap.add_argument("--from-start", action="store_true"); a = ap.parse_args(); require_consent(a)
    cfg = load_config(a.config, DEFAULTS); s = Sender(cfg, "linux_auth"); host = socket.gethostname().upper()
    with open(a.file, "r", errors="ignore") as f:
        if not a.from_start: f.seek(0, os.SEEK_END)
        print(f"[linux_auth] tailing {a.file} -> {cfg['api_url']}")
        while True:
            line = f.readline()
            if not line: s.flush(); time.sleep(1); continue
            p = parse_line(line)
            if p:
                ts = p.pop("ts"); extra = {"ts": ts} if ts else {}
                et = p.pop("event_type"); un = p.pop("username")
                s.add(et, un, device=host, success=(et != "login_failure"), **{k: v for k, v in p.items() if v}, **extra)

if __name__ == "__main__": main()
