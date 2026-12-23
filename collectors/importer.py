"""CSV / JSON importer. Columns: ts,username,event_type[,device,resource,action,ip,bytes,success]
  python importer.py ../data/sample_labelled.csv --api http://localhost:8000 --key collector-dev-key
"""
import argparse, csv, json
from common import Sender

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("file"); ap.add_argument("--api", default="http://localhost:8000"); ap.add_argument("--key", default="collector-dev-key")
    a = ap.parse_args(); s = Sender({"api_url": a.api.rstrip("/"), "api_key": a.key}, "import")
    rows = json.load(open(a.file)) if a.file.endswith(".json") else list(csv.DictReader(open(a.file)))
    n = 0
    for r in rows:
        r = {k: v for k, v in r.items() if v not in ("", None)}
        if "success" in r and isinstance(r["success"], str): r["success"] = r["success"].lower() in ("1", "true", "yes")
        if "bytes" in r: r["bytes"] = int(float(r["bytes"]))
        et, u = r.pop("event_type"), r.pop("username"); r.pop("source", None)
        s.buf.append({"event_type": et, "username": u, "source": "import", **r}); n += 1
        if len(s.buf) >= 500: s.flush()
    s.flush(); print(f"imported {n} rows")

if __name__ == "__main__": main()
