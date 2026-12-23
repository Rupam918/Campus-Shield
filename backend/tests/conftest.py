import os, tempfile, pathlib
_tmp = tempfile.mkdtemp()
os.environ.update(SQLITE_PATH=str(pathlib.Path(_tmp) / "t.db"), MODEL_DIR=str(pathlib.Path(_tmp) / "m"), AUTO_SEED="1",
                  SEED_STUDENTS="60", SEED_FACULTY="8", SEED_ADMINS="5", HISTORY_DAYS="14", FRONTEND_DIST="/nonexistent")
import pytest
from fastapi.testclient import TestClient
from app.main import app

@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c

def _tok(client, u, p):
    r = client.post("/api/v1/auth/login", json={"username": u, "password": p}); assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}

@pytest.fixture(scope="session")
def admin(client): return _tok(client, "admin", "Admin@123")
@pytest.fixture(scope="session")
def analyst(client): return _tok(client, "analyst", "Analyst@123")
@pytest.fixture(scope="session")
def viewer(client): return _tok(client, "viewer", "Viewer@123")
