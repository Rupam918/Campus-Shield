"""Standalone (re)training + evaluation: trains on whatever is in the configured database and prints the metrics.
  cd backend && python ../ml/train.py"""
import sys, json, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "backend"))
from app.db import SessionLocal
from app import ml
with SessionLocal() as db:
    m = ml.train(db); m.pop("sweep", None); print(json.dumps(m, indent=2))
