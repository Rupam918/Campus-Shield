"""Simulator CLI.
  python simulator/cli.py demo   --api http://localhost:8000      # the Rahul story, streamed live via the API
  python simulator/cli.py scenario bulk_download --api ...        # inject one attack scenario
  python simulator/cli.py export-dataset data/sample_labelled.csv # labelled CSV for training/evaluation
Needs the backend package on the path (run from the repo root)."""
import argparse, json, sys, time, urllib.request, pathlib, csv
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "backend"))
from app import simulation as sim

def post(api, path, key, body, token=None):
    h = {"Content-Type": "application/json"}; h.update({"Authorization": f"Bearer {token}"} if token else {"X-API-Key": key})
    return json.load(urllib.request.urlopen(urllib.request.Request(api + path, json.dumps(body, default=str).encode(), h)))

def main():
    ap = argparse.ArgumentParser(); sp = ap.add_subparsers(dest="cmd", required=True)
    for n in ("demo", "scenario"):
        p = sp.add_parser(n); p.add_argument("--api", default="http://localhost:8000"); p.add_argument("--key", default="collector-dev-key"); p.add_argument("--pace", type=float, default=2.0)
        if n == "scenario": p.add_argument("name", choices=sim.SCENARIOS); p.add_argument("--user")
    e = sp.add_parser("export-dataset"); e.add_argument("out"); e.add_argument("--days", type=int, default=14); e.add_argument("--students", type=int, default=40)
    a = ap.parse_args()
    users = sim.build_population(200, 30, 10)
    ser = lambda evs: [{**ev, "ts": ev["ts"].isoformat()} for ev in evs]
    if a.cmd == "demo":
        for text, evs in sim.rahul_demo_steps(users[0]):
            r = post(a.api, "/api/v1/events/batch", a.key, {"events": ser(evs)})
            print(f"{text}\n   -> risk {r['results'][0]['risk'] if r['results'] else '-'}  alert={r['results'][0]['alert'] if r['results'] else None}"); time.sleep(a.pace)
    elif a.cmd == "scenario":
        u = next((x for x in users if x["username"] == a.user), None) or sim.pick_user(users, a.name, __import__("random").Random())
        evs = sim.scenario(a.name, u, sim.recent_local(2, 10) if a.name in ("bulk_download", "compromised_account") else sim.recent_local(14, 0))
        for i in range(0, len(evs), 20): print(post(a.api, "/api/v1/events/batch", a.key, {"events": ser(evs[i:i+20])})["accepted"], "accepted")
    else:
        from datetime import datetime, timezone
        sub = users[:a.students] + users[200:208] + users[230:233]
        end = datetime.now(timezone.utc).replace(tzinfo=None, hour=0, minute=0, second=0)
        evs = sim.history(sub, a.days, end) + sim.history_scenarios(sub, end, a.days, per_type=3)
        with open(a.out, "w", newline="") as f:
            w = csv.writer(f); w.writerow(["ts", "username", "device", "event_type", "resource", "action", "ip", "bytes", "success", "label"])
            for ev in sorted(evs, key=lambda x: x["ts"]): w.writerow([ev["ts"].isoformat(), ev["username"], ev["device"], ev["event_type"], ev["resource"], ev["action"], ev["ip"], ev["bytes"], ev["success"], ev["raw"].get("label", "normal")])
        print("wrote", a.out, len(evs), "events")
if __name__ == "__main__": main()
