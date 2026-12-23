"""Shared sender used by every collector: batches events and POSTs them to the CampusShield API."""
import json, os, sys, time, urllib.request, urllib.error
from datetime import datetime, timezone

CONSENT_NOTICE = """
================================================================
 CampusShield AI collector - CONSENT NOTICE
 This agent records security-relevant activity on THIS machine and
 sends it to your CampusShield server. Run it ONLY on systems you
 own or are explicitly authorised to monitor. Monitoring other
 people without authorisation may be illegal.
================================================================"""

def require_consent(args):
    print(CONSENT_NOTICE)
    if not getattr(args, "consent", False):
        sys.exit("Refusing to start: pass --consent to confirm you are authorised to monitor this system.")

def load_config(path, defaults):
    cfg = dict(defaults)
    if path and os.path.exists(path):
        cfg.update(json.load(open(path)))
    cfg["api_url"] = os.getenv("CAMPUSSHIELD_API", cfg["api_url"]).rstrip("/")
    cfg["api_key"] = os.getenv("CAMPUSSHIELD_KEY", cfg["api_key"])
    return cfg

class Sender:
    def __init__(self, cfg, source):
        self.url, self.key, self.source, self.buf = cfg["api_url"], cfg["api_key"], source, []
        self.last = time.time()
    def add(self, event_type, username, **kw):
        ev = {"ts": datetime.now(timezone.utc).isoformat(), "username": username, "event_type": event_type, "source": self.source, **kw}
        self.buf.append(ev)
        if len(self.buf) >= 20 or time.time() - self.last > 2: self.flush()
    def flush(self):
        if not self.buf: return
        body = json.dumps({"events": self.buf}).encode()
        req = urllib.request.Request(self.url + "/api/v1/events/batch", body, {"Content-Type": "application/json", "X-API-Key": self.key})
        try:
            r = json.load(urllib.request.urlopen(req, timeout=10)); print(f"[sent] {len(self.buf)} events -> accepted {r['accepted']}")
            self.buf = []
        except (urllib.error.URLError, OSError) as e:
            print(f"[warn] API unreachable ({e}); keeping {len(self.buf)} events for retry"); self.buf = self.buf[-2000:]
        self.last = time.time()
