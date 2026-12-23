"""Central configuration. Every secret / tunable comes from the environment."""
import os
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
USE_SQLITE = os.getenv("USE_SQLITE", "1") == "1"
DATABASE_URL = os.getenv("DATABASE_URL") or (
    f"sqlite:///{os.getenv('SQLITE_PATH', BASE / 'campusshield.db')}" if USE_SQLITE
    else "postgresql+psycopg2://campus:campus@db:5432/campusshield")
JWT_SECRET = os.getenv("JWT_SECRET", "dev-only-change-me-" + "x" * 24)
ACCESS_MIN = int(os.getenv("ACCESS_TOKEN_MINUTES", "30"))
REFRESH_DAYS = int(os.getenv("REFRESH_TOKEN_DAYS", "7"))
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:8000,http://127.0.0.1:5173").split(",")]
MODEL_DIR = Path(os.getenv("MODEL_DIR", BASE / "models"))
FRONTEND_DIST = Path(os.getenv("FRONTEND_DIST", BASE.parent / "frontend" / "dist"))
# Local clock offset (minutes from UTC) used for "office hours" logic. 330 = IST.
LOCAL_OFFSET_MIN = int(os.getenv("LOCAL_OFFSET_MIN", "330"))
AUTO_SEED = os.getenv("AUTO_SEED", "1") == "1"
SEED_USERS = int(os.getenv("SEED_STUDENTS", "200")), int(os.getenv("SEED_FACULTY", "30")), int(os.getenv("SEED_ADMINS", "10"))
HISTORY_DAYS = int(os.getenv("HISTORY_DAYS", "14"))
RETENTION_DAYS = int(os.getenv("RETENTION_DAYS", "90"))
MODEL_DIR.mkdir(parents=True, exist_ok=True)
