"""Incident report export (PDF via reportlab, CSV) and weekly summary."""
import csv, io
from datetime import timedelta
from sqlalchemy.orm import Session
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from .models import Alert, AlertEvent, Event, Note, User, Device
from .timeutil import utcnow

def incident_data(db: Session, alert_id: int) -> dict | None:
    a = db.get(Alert, alert_id)
    if not a: return None
    u = db.get(User, a.user_id)
    ev = (db.query(Event).join(AlertEvent, AlertEvent.event_id == Event.id).filter(AlertEvent.alert_id == a.id).order_by(Event.ts).limit(500).all())
    dev = {d.id: d.name for d in db.query(Device).filter(Device.id.in_({e.device_id for e in ev if e.device_id}))} if ev else {}
    notes = db.query(Note).filter_by(alert_id=a.id).order_by(Note.ts).all()
    return {"alert": a, "user": u, "events": ev, "devices": dev, "notes": notes}

def incident_csv(d: dict) -> bytes:
    out = io.StringIO(); w = csv.writer(out)
    a, u = d["alert"], d["user"]
    w.writerow(["alert_id", "user", "severity", "status", "risk_score", "mitre", "title"])
    w.writerow([a.id, u.username, a.severity, a.status, a.risk_score, a.mitre_tag, a.title])
    w.writerow([]); w.writerow(["ts", "event_type", "resource", "device", "ip", "bytes", "success", "source"])
    for e in d["events"]:
        w.writerow([e.ts.isoformat(), e.event_type, e.resource, d["devices"].get(e.device_id), e.ip, e.bytes, e.success, e.source])
    w.writerow([]); w.writerow(["note_ts", "author", "text"])
    for n in d["notes"]: w.writerow([n.ts.isoformat(), n.author, n.text])
    return out.getvalue().encode()

def incident_pdf(d: dict, generated_by: str) -> bytes:
    a, u = d["alert"], d["user"]; ex = a.explanation or {}
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18*mm, rightMargin=18*mm, topMargin=16*mm, bottomMargin=16*mm, title=f"Incident #{a.id}")
    st = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=st["Title"], textColor=colors.HexColor("#0B3A5B"), alignment=0, fontSize=20)
    h2 = ParagraphStyle("h2", parent=st["Heading2"], textColor=colors.HexColor("#0E7490"))
    body = st["BodyText"]
    sev_col = {"critical": "#F43F5E", "high": "#F97316", "medium": "#CA8A04", "low": "#16A34A"}[a.severity]
    S = [Paragraph("CampusShield AI - Incident Report", h1),
         Paragraph(f"Incident #{a.id} &nbsp; <font color='{sev_col}'><b>{a.severity.upper()}</b></font> &nbsp; status: <b>{a.status.replace('_',' ')}</b>", body),
         Paragraph(f"Generated {utcnow():%Y-%m-%d %H:%M} UTC by {generated_by}", body), Spacer(1, 6)]
    t = Table([["User", f"{u.full_name} ({u.username})"], ["Department / role", f"{u.department} / {u.role}"], ["Risk score", f"{a.risk_score:.0f} / 100"],
               ["Assignee", a.assignee or "unassigned"], ["MITRE ATT&CK", a.mitre_tag or "n/a"], ["Opened", f"{a.created:%Y-%m-%d %H:%M} UTC"]], colWidths=[40*mm, 125*mm])
    t.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 9), ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E6F6FA")), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey)]))
    S += [t, Paragraph("Why is this suspicious?", h2)]
    for r in ex.get("reasons", []): S.append(Paragraph("&bull; " + r.replace("&", "&amp;"), body))
    S.append(Paragraph("Top contributing features", h2))
    rows = [["Feature", "Observed", "Typical", "Share"]] + [[c["label"], f"{c['value']:.1f}", f"{c['typical']:.1f}", f"{c['share']*100:.0f}%"] for c in ex.get("contributions", [])]
    ct = Table(rows, colWidths=[85*mm, 28*mm, 28*mm, 24*mm]); ct.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 8.5), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0E7490")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]))
    S += [ct, Paragraph("Risk score components", h2),
          Paragraph(" &nbsp; ".join(f"<b>{k}</b>: {v}" for k, v in (ex.get("components") or {}).items()), body), Paragraph("Evidence timeline", h2)]
    ev = d["events"][-60:]
    er = [["Time (UTC)", "Type", "Resource", "Device", "KB"]] + [[e.ts.strftime("%m-%d %H:%M:%S"), e.event_type, (e.resource or "")[-38:], d["devices"].get(e.device_id) or "", f"{(e.bytes or 0)/1024:,.0f}"] for e in ev]
    et = Table(er, colWidths=[30*mm, 32*mm, 66*mm, 28*mm, 14*mm], repeatRows=1)
    et.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 7), ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E6F6FA"))]))
    S += [et, Paragraph(f"({len(d['events'])} linked events, last {len(ev)} shown)", body), Paragraph("Analyst notes", h2)]
    S += [Paragraph(f"<b>{n.author}</b> ({n.ts:%m-%d %H:%M}): {n.text.replace('&','&amp;').replace('<','&lt;')}", body) for n in d["notes"]] or [Paragraph("No notes.", body)]
    doc.build(S)
    return buf.getvalue()

def weekly_summary(db: Session) -> dict:
    since = utcnow() - timedelta(days=7)
    al = db.query(Alert).filter(Alert.created >= since).all()
    by_sev, by_status, by_user = {}, {}, {}
    for a in al:
        by_sev[a.severity] = by_sev.get(a.severity, 0) + 1
        by_status[a.status] = by_status.get(a.status, 0) + 1
        by_user[a.user_id] = by_user.get(a.user_id, 0) + 1
    top = []
    for uid, n in sorted(by_user.items(), key=lambda x: -x[1])[:8]:
        u = db.get(User, uid); top.append({"username": u.username, "department": u.department, "alerts": n})
    daily = {}
    for a in al:
        k = a.created.strftime("%Y-%m-%d"); daily[k] = daily.get(k, 0) + 1
    n_ev = db.query(Event).filter(Event.ts >= since).count()
    resolved = [a for a in al if a.status in ("confirmed", "resolved", "false_positive")]
    fp = sum(a.status == "false_positive" for a in resolved)
    return {"period_start": since.isoformat(), "total_alerts": len(al), "by_severity": by_sev, "by_status": by_status, "top_users": top,
            "daily": [{"day": k, "alerts": v} for k, v in sorted(daily.items())], "events_ingested": n_ev,
            "false_positive_rate": round(fp / len(resolved), 3) if resolved else None}

def weekly_csv(s: dict) -> bytes:
    out = io.StringIO(); w = csv.writer(out)
    w.writerow(["metric", "value"]); w.writerow(["total_alerts", s["total_alerts"]]); w.writerow(["events_ingested", s["events_ingested"]])
    for k, v in s["by_severity"].items(): w.writerow([f"severity_{k}", v])
    for k, v in s["by_status"].items(): w.writerow([f"status_{k}", v])
    w.writerow([]); w.writerow(["top_user", "department", "alerts"])
    for t in s["top_users"]: w.writerow([t["username"], t["department"], t["alerts"]])
    return out.getvalue().encode()
