"""Windows login monitor: Security events 4624 (logon success) and 4625 (logon failure).
Uses `wevtutil` (built in, no pip needed). Run in an elevated prompt (reading the Security log needs admin rights).

  python windows_monitor.py --consent --config config.example.json
"""
import argparse, re, socket, subprocess, sys, time
import xml.etree.ElementTree as ET
from common import require_consent, load_config, Sender

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
DEFAULTS = {"api_url": "http://localhost:8000", "api_key": "collector-dev-key", "poll_seconds": 5, "ignore_accounts": ["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"],
            "interactive_logon_types": ["2", "7", "10", "11"]}

def query(last_record_id):
    q = f"*[System[(EventID=4624 or EventID=4625)" + (f" and EventRecordID>{last_record_id}" if last_record_id else "") + "]]"
    out = subprocess.run(["wevtutil", "qe", "Security", f"/q:{q}", "/c:200", "/rd:false", "/f:xml"], capture_output=True, text=True)
    if out.returncode != 0: raise RuntimeError(out.stderr.strip() or "wevtutil failed (run as Administrator)")
    return re.findall(r"<Event .*?</Event>", out.stdout, re.S)

def parse(xml):
    r = ET.fromstring(xml)
    eid = int(r.find("e:System/e:EventID", NS).text); rec = int(r.find("e:System/e:EventRecordID", NS).text)
    ts = r.find("e:System/e:TimeCreated", NS).get("SystemTime")
    d = {x.get("Name"): (x.text or "") for x in r.findall("e:EventData/e:Data", NS)}
    return eid, rec, ts, d

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--consent", action="store_true"); ap.add_argument("--config"); ap.add_argument("--once", action="store_true")
    a = ap.parse_args(); require_consent(a)
    if sys.platform != "win32": sys.exit("windows_monitor.py only runs on Windows. Use linux_auth.py on Linux, or the simulator.")
    cfg = load_config(a.config, DEFAULTS); s = Sender(cfg, "windows"); host = socket.gethostname().upper(); last = 0
    print(f"[windows_monitor] watching Security log on {host}, sending to {cfg['api_url']}")
    while True:
        try:
            for xml in query(last):
                eid, rec, ts, d = parse(xml); last = max(last, rec)
                user = d.get("TargetUserName", "")
                if not user or user.upper() in cfg["ignore_accounts"] or user.endswith("$"): continue
                if eid == 4624 and d.get("LogonType") not in cfg["interactive_logon_types"]: continue
                s.add("login_success" if eid == 4624 else "login_failure", user.lower(), ts=ts.replace("Z", "+00:00") if "Z" in ts else ts, device=host,
                      ip=d.get("IpAddress") if d.get("IpAddress") not in ("-", "::1", "127.0.0.1", "") else None, success=(eid == 4624),
                      action="logon", raw={"event_id": eid, "logon_type": d.get("LogonType"), "workstation": d.get("WorkstationName")})
            s.flush()
        except Exception as e:
            print("[warn]", e)
        if a.once: break
        time.sleep(cfg["poll_seconds"])

if __name__ == "__main__": main()
