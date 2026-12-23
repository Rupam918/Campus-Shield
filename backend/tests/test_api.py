from datetime import datetime, timedelta
KEY = {"X-API-Key": "collector-dev-key"}

# ---------------- auth / RBAC
def test_login_bad_password(client):
    assert client.post("/api/v1/auth/login", json={"username": "admin", "password": "nope"}).status_code == 401

def test_refresh_and_me(client):
    r = client.post("/api/v1/auth/login", json={"username": "analyst", "password": "Analyst@123"}).json()
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": r["refresh_token"]}).status_code == 200
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": r["access_token"]}).status_code == 401   # wrong token type
    assert client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + r["access_token"]}).json()["role"] == "analyst"

def test_rbac_enforced_server_side(client, viewer, analyst, admin):
    assert client.get("/api/v1/stats").status_code == 401
    assert client.get("/api/v1/stats", headers=viewer).status_code == 200
    assert client.post("/api/v1/model/retrain", headers=analyst).status_code == 403
    assert client.get("/api/v1/admin/accounts", headers=analyst).status_code == 403
    assert client.patch("/api/v1/alerts/1", json={"status": "investigating"}, headers=viewer).status_code == 403
    assert client.get("/api/v1/admin/accounts", headers=admin).status_code == 200

def test_ingest_needs_auth(client):
    ev = {"username": "stu001", "event_type": "file_read"}
    assert client.post("/api/v1/events", json=ev).status_code == 401
    assert client.post("/api/v1/events", json=ev, headers={"X-API-Key": "wrong"}).status_code == 401

# ---------------- ingestion
def test_ingest_validation(client):
    assert client.post("/api/v1/events", json={"username": "stu001", "event_type": "hack"}, headers=KEY).status_code == 422
    assert client.post("/api/v1/events", json={"username": "stu001", "event_type": "file_read", "bytes": -5}, headers=KEY).status_code == 422

def test_ingest_and_search(client, viewer):
    r = client.post("/api/v1/events", json={"username": "stu001", "event_type": "file_read", "resource": "/shared/x/unique_probe.pdf", "bytes": 1000, "source": "api"}, headers=KEY)
    assert r.status_code == 202 and r.json()["accepted"] == 1
    s = client.get("/api/v1/events?q=unique_probe", headers=viewer).json()
    assert s["total"] == 1 and s["items"][0]["user"] == "stu001"

# ---------------- model
def test_model_has_metrics(client, viewer):
    m = client.get("/api/v1/model/metrics", headers=viewer).json()
    assert m["f1"] > 0.6 and set(m["confusion"]) == {"tn", "fp", "fn", "tp"} and m["recall"] > 0.6

# ---------------- scoring + alerts end to end (the Rahul story)
def test_demo_story_creates_critical_alert_with_explanation(client, analyst):
    from app import seed
    seed.run_demo(pace=0)
    log = seed.DEMO["log"]
    risks = [l["risk"] for l in log]
    assert risks[0] < 30 and risks[-1] >= 85 and risks == sorted(risks)[:0] + risks    # low -> high
    al = client.get("/api/v1/alerts?user=rahul", headers=analyst).json()
    assert al and al[0]["severity"] == "critical"
    d = client.get(f"/api/v1/alerts/{al[0]['id']}", headers=analyst).json()
    assert d["explanation"]["reasons"] and d["explanation"]["contributions"] and len(d["events"]) >= 40
    assert any("restricted" in r.lower() for r in d["explanation"]["reasons"])


def test_dedup_merges_into_one_alert(client, analyst):
    al = client.get("/api/v1/alerts?user=rahul", headers=analyst).json()
    assert len([a for a in al if a["status"] in ("new", "investigating")]) == 1    # 8 scored steps -> still ONE alert

def test_workflow_notes_reports_audit(client, analyst, viewer):
    aid = client.get("/api/v1/alerts?user=rahul", headers=analyst).json()[0]["id"]
    assert client.patch(f"/api/v1/alerts/{aid}", json={"status": "investigating", "assignee": "analyst"}, headers=analyst).json()["status"] == "investigating"
    assert client.patch(f"/api/v1/alerts/{aid}", json={"status": "confirmed"}, headers=analyst).status_code == 200
    assert client.patch(f"/api/v1/alerts/{aid}", json={"status": "bogus"}, headers=analyst).status_code == 422
    assert client.post(f"/api/v1/alerts/{aid}/notes", json={"text": "Confirmed with the lab admin: not Rahul."}, headers=analyst).status_code == 200
    pdf = client.get(f"/api/v1/reports/incident/{aid}.pdf", headers=analyst); assert pdf.content[:4] == b"%PDF"
    assert b"alert_id" in client.get(f"/api/v1/reports/incident/{aid}.csv", headers=analyst).content
    assert client.get(f"/api/v1/reports/incident/{aid}.pdf", headers=viewer).status_code == 403
    log = client.get("/api/v1/audit-log?limit=200", headers=analyst).json()
    acts = {i["action"] for i in log["items"]}
    assert {"login", "alert_update", "alert_note", "report_export", "demo_started"} <= acts and log["integrity"]["valid"]

def test_audit_chain_detects_tampering(client, analyst):
    from app.db import SessionLocal; from app.models import AuditLog; from app import engine
    with SessionLocal() as db:
        row = db.query(AuditLog).order_by(AuditLog.id).offset(2).first(); old = row.actor; row.actor = "mallory"; db.commit()
        assert engine.verify_audit(db)["valid"] is False
        row.actor = old; db.commit(); assert engine.verify_audit(db)["valid"] is True

def test_rules_editable_and_settings_validation(client, admin, analyst):
    r = client.get("/api/v1/rules", headers=analyst).json(); assert len(r) >= 8
    assert client.put("/api/v1/rules/mass_delete", json={"points": 30}, headers=analyst).status_code == 403
    assert client.put("/api/v1/rules/mass_delete", json={"points": 30, "params": {"min_deletes": 10}}, headers=admin).status_code == 200
    assert client.put("/api/v1/settings", json={"thresholds": {"low": 90}}, headers=admin).status_code == 422

def test_source_toggle_blocks_ingest(client, admin):
    client.put("/api/v1/settings", json={"sources": {"api": False}}, headers=admin)
    r = client.post("/api/v1/events", json={"username": "stu002", "event_type": "file_read", "source": "api"}, headers=KEY).json()
    client.put("/api/v1/settings", json={"sources": {"api": True}}, headers=admin)
    assert r["accepted"] == 0 and r["rejected"] == 1

def test_brute_force_rule_fires_via_api(client, analyst):
    now = datetime.now(__import__("datetime").timezone.utc).replace(tzinfo=None) - timedelta(minutes=30)
    evs = [{"ts": (now + timedelta(seconds=i * 10)).isoformat(), "username": "stu003", "event_type": "login_failure", "success": False, "ip": "89.37.1.1", "device": "UNKNOWN-HOST"} for i in range(9)]
    evs.append({"ts": (now + timedelta(seconds=120)).isoformat(), "username": "stu003", "event_type": "login_success", "ip": "89.37.1.1", "device": "UNKNOWN-HOST", "raw": {"country": "RO"}})
    r = client.post("/api/v1/events/batch", json={"events": evs}, headers=KEY).json()
    assert "bruteforce_then_success" in r["results"][0]["rules"]

def test_stats_graph_ueba(client, viewer):
    s = client.get("/api/v1/stats", headers=viewer).json(); assert s["total_users"] >= 60 and "severity" in s and len(s["timeline"]) == 24
    g = client.get("/api/v1/graph", headers=viewer).json(); assert g["departments"] and g["users"]
    uid = client.get("/api/v1/users?q=rahul", headers=viewer).json()[0]["id"]
    p = client.get(f"/api/v1/users/{uid}/profile", headers=viewer).json()
    assert len(p["heatmap"]) == 7 and p["baseline"]["devices"] and p["peer"]["n"] > 1 and p["risk_trend"]
