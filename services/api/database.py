# services/api/database.py
# dashboard api queries, plus incident writes

import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine, text

# load .env from project root
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

# DATABASE_URL = (
#     f"postgresql+psycopg://{os.getenv('POSTGRES_USER')}:"
#     f"{os.getenv('POSTGRES_PASSWORD')}@localhost:5433/"
#     f"{os.getenv('POSTGRES_DB')}"
# )
#
# engine = create_engine(DATABASE_URL)

# hosted database Customer side
if os.getenv("HOSTED_DATABASE_URL"):
    DATABASE_URL = os.getenv("HOSTED_DATABASE_URL").replace("postgresql://", "postgresql+psycopg://", 1)
else:
    DATABASE_URL = (
        f"postgresql+psycopg://{os.getenv('POSTGRES_USER')}:"
        f"{os.getenv('POSTGRES_PASSWORD')}@localhost:5433/"
        f"{os.getenv('POSTGRES_DB')}"
    )

engine = create_engine(DATABASE_URL)


ALERT_COLUMNS = """
    a.id, a.created_at, a.rule_name, a.severity,
    a.mitre_technique, a.host, a.source_ip, a.username,
    a.event_count, a.window_start, a.window_end, a.event_ids,
    a.status AS alert_status,
    v.id AS verdict_id, v.verdict, v.confidence, v.summary,
    v.recommended_action, v.model,
    v.status AS review_status, v.human_verdict, v.reviewed_at
"""

LATEST_VERDICT = """
    LEFT JOIN LATERAL (
        SELECT * FROM triage_verdicts
        WHERE alert_id = a.id
        ORDER BY id DESC
        LIMIT 1
    ) v ON TRUE
"""


def list_alerts(owner_id=None):
    # all alerts from alerts, each with its latest verdict
    # with an owner, only alerts whose events carry that owner
    where = ""
    params = {}
    if owner_id is not None:
        where = "WHERE EXISTS (SELECT 1 FROM events e WHERE e.id = ANY(a.event_ids) AND e.owner_id = :owner_id)"
        params = {"owner_id": owner_id}
    sql = f"""
        SELECT {ALERT_COLUMNS}
        FROM alerts a
        {LATEST_VERDICT}
        {where}
        ORDER BY a.id
    """
    with engine.connect() as connection:
        rows = connection.execute(text(sql), params).mappings().all()
    return [dict(row) for row in rows]


def get_alert_detail(alert_id, owner_id=None):
    # one alert from alerts, with latest verdict and its events
    # with an owner, only when its events carry that owner
    where = "WHERE a.id = :alert_id"
    params = {"alert_id": alert_id}
    if owner_id is not None:
        where = where + " AND EXISTS (SELECT 1 FROM events e WHERE e.id = ANY(a.event_ids) AND e.owner_id = :owner_id)"
        params["owner_id"] = owner_id
    sql = f"""
        SELECT {ALERT_COLUMNS}
        FROM alerts a
        {LATEST_VERDICT}
        {where}
    """
    with engine.connect() as connection:
        row = connection.execute(
            text(sql), params
        ).mappings().one_or_none()
    if row is None:
        return None
    alert = dict(row)
    events_sql = """
        SELECT id, event_time, host, source, event_type, username,
               source_ip, outcome, raw
        FROM events
        WHERE id = ANY(CAST(:event_ids AS BIGINT[]))
        ORDER BY id
    """
    with engine.connect() as connection:
        rows = connection.execute(
            text(events_sql), {"event_ids": list(alert["event_ids"])}
        ).mappings().all()
    alert["events"] = [dict(r) for r in rows]
    return alert

# true when the verdict's alert has an event of this owner
def verdict_owned(verdict_id, owner_id):
    sql = text(
        "SELECT 1 FROM triage_verdicts v "
        "JOIN alerts a ON a.id = v.alert_id "
        "JOIN events e ON e.id = ANY(a.event_ids) "
        "WHERE v.id = :verdict_id AND e.owner_id = :owner_id LIMIT 1"
    )
    params = {"verdict_id": verdict_id, "owner_id": owner_id}
    with engine.connect() as connection:
        return connection.execute(sql, params).first() is not None

# overview
def overview_counts(owner_id=None):
    # overview page counts from events, alerts, triage_verdicts
    # with an owner, only that owner's events, alerts, and verdicts
    params = {"owner_id": owner_id} if owner_id is not None else {}
    events_where = "WHERE owner_id = :owner_id" if owner_id is not None else ""
    alert_exists = "EXISTS (SELECT 1 FROM events e WHERE e.id = ANY(a.event_ids) AND e.owner_id = :owner_id)" if owner_id is not None else "TRUE"
    verdict_exists = "EXISTS (SELECT 1 FROM alerts a JOIN events e ON e.id = ANY(a.event_ids) WHERE a.id = v.alert_id AND e.owner_id = :owner_id)" if owner_id is not None else "TRUE"
    counts = {}
    simple = {
        "events": f"SELECT COUNT(*) FROM events {events_where}",
        "alerts": f"SELECT COUNT(*) FROM alerts a WHERE {alert_exists}",
        "pending_reviews":
            "SELECT COUNT(*) FROM triage_verdicts v "
            f"WHERE status = 'pending' AND {verdict_exists}",
        "corrections":
            "SELECT COUNT(*) FROM triage_verdicts v "
            f"WHERE status = 'corrected' AND {verdict_exists}",
    }
    with engine.connect() as connection:
        for key, sql in simple.items():
            counts[key] = connection.execute(text(sql), params).scalar_one()
        rows = connection.execute(text(f"""
            SELECT COALESCE(human_verdict, verdict) AS final_verdict,
                   COUNT(*) AS n
            FROM triage_verdicts v
            WHERE status IN ('approved', 'corrected')
            AND {verdict_exists}
            GROUP BY final_verdict
        """), params).mappings().all()
    counts["final_verdicts"] = {
        row["final_verdict"]: row["n"] for row in rows
    }
    return counts

# incidents

def final_verdict_of(alert):
    # final verdict word: human_verdict if set, else verdict
    return alert.get("human_verdict") or alert.get("verdict")


def incident_eligible(alert):
    # true only when reviewed and the final verdict is true_positive
    reviewed = alert.get("review_status") in ("approved", "corrected")
    return reviewed and final_verdict_of(alert) == "true_positive"


def incident_title(alert):
    # title from rule name and source ip
    return f"{alert['rule_name']} from {alert['source_ip']}"


def get_incident_for_alert(alert_id):
    # incident from incidents for one alert, or none
    sql = text(
        "SELECT id, alert_id, created_at, title, status, notes, closed_at "
        "FROM incidents WHERE alert_id = :alert_id"
    )
    with engine.connect() as conn:
        row = conn.execute(sql, {"alert_id": alert_id}).mappings().first()
    return dict(row) if row else None


def create_incident(alert):
    # insert incident into incidents, return the new row
    sql = text(
        "INSERT INTO incidents (alert_id, title) VALUES (:alert_id, :title) "
        "RETURNING id, alert_id, created_at, title, status, notes, closed_at"
    )
    params = {"alert_id": alert["id"], "title": incident_title(alert)}
    with engine.begin() as conn:
        row = conn.execute(sql, params).mappings().first()
    return dict(row)


def list_incidents(owner_id=None):
    # incidents from incidents, joined with alerts
    # with an owner, only incidents whose alert events carry that owner
    where = ""
    params = {}
    if owner_id is not None:
        where = (
            "WHERE EXISTS (SELECT 1 FROM events e "
            "WHERE e.id = ANY(a.event_ids) AND e.owner_id = :owner_id) "
        )
        params = {"owner_id": owner_id}
    sql = text(
        "SELECT i.id, i.alert_id, i.created_at, i.title, i.status, "
        "i.notes, i.closed_at, a.rule_name, a.severity, a.source_ip "
        "FROM incidents i JOIN alerts a ON a.id = i.alert_id "
        + where
        + "ORDER BY i.id"
    )
    with engine.connect() as conn:
        rows = conn.execute(sql, params).mappings().all()
    return [dict(row) for row in rows]


def get_incident(incident_id, owner_id=None):
    # one incident from incidents, or none
    # with an owner, only when its alert events carry that owner
    owner_sql = ""
    params = {"incident_id": incident_id}
    if owner_id is not None:
        owner_sql = (
            " AND EXISTS (SELECT 1 FROM alerts a JOIN events e "
            "ON e.id = ANY(a.event_ids) "
            "WHERE a.id = incidents.alert_id AND e.owner_id = :owner_id)"
        )
        params["owner_id"] = owner_id
    sql = text(
        "SELECT id, alert_id, created_at, title, status, notes, closed_at "
        "FROM incidents WHERE id = :incident_id" + owner_sql
    )
    with engine.connect() as conn:
        row = conn.execute(sql, params).mappings().first()
    return dict(row) if row else None


def update_incident(incident_id, status, notes):
    # update status and notes in incidents, return id or none
    sql = text(
        "UPDATE incidents SET status = :status, notes = :notes, "
        "closed_at = CASE WHEN :status = 'closed' THEN now() "
        "WHEN :status = 'open' THEN NULL ELSE closed_at END "
        "WHERE id = :incident_id RETURNING id"
    )
    params = {"incident_id": incident_id, "status": status, "notes": notes}
    with engine.begin() as conn:
        found = conn.execute(sql, params).scalar_one_or_none()
    return found

# shift log

def shift_summary(hours, owner_id=None):
    # live summary for the last N hours, nothing stored
    # with an owner, only that owner's events, alerts, reviews, and incidents
    since_sql = "now() - INTERVAL '1 hour' * :hours"
    params = {"hours": hours}
    owner_event = ""
    owner_alert = ""
    owner_verdict = ""
    owner_incident = ""
    if owner_id is not None:
        params["owner_id"] = owner_id
        owner_event = " AND owner_id = :owner_id"
        owner_alert = " AND EXISTS (SELECT 1 FROM events e WHERE e.id = ANY(a.event_ids) AND e.owner_id = :owner_id)"
        owner_verdict = " AND EXISTS (SELECT 1 FROM alerts a JOIN events e ON e.id = ANY(a.event_ids) WHERE a.id = v.alert_id AND e.owner_id = :owner_id)"
        owner_incident = " AND EXISTS (SELECT 1 FROM events e WHERE e.id = ANY(a.event_ids) AND e.owner_id = :owner_id)"
    with engine.connect() as conn:
        events_count = conn.execute(
            text(f"SELECT COUNT(*) FROM events WHERE event_time >= {since_sql}{owner_event}"),
            params,
        ).scalar_one()
        alerts = conn.execute(
            text(
                "SELECT a.id, a.created_at, a.rule_name, a.severity, "
                "a.source_ip, a.event_count, v.verdict, v.human_verdict, "
                "v.status AS review_status FROM alerts a "
                "LEFT JOIN LATERAL ("
                "SELECT verdict, human_verdict, status FROM triage_verdicts "
                "WHERE alert_id = a.id ORDER BY id DESC LIMIT 1"
                ") v ON true "
                f"WHERE a.created_at >= {since_sql}{owner_alert} ORDER BY a.id"
            ),
            params,
        ).mappings().all()
        reviews = conn.execute(
            text(
                "SELECT v.id, v.alert_id, v.verdict, v.human_verdict, v.status, "
                "v.reviewed_at FROM triage_verdicts v "
                f"WHERE v.reviewed_at >= {since_sql}{owner_verdict} ORDER BY v.id"
            ),
            params,
        ).mappings().all()
        incidents = conn.execute(
            text(
                "SELECT i.id, i.alert_id, i.title, i.status, i.created_at "
                "FROM incidents i JOIN alerts a ON a.id = i.alert_id "
                f"WHERE i.created_at >= {since_sql}{owner_incident} ORDER BY i.id"
            ),
            params,
        ).mappings().all()
        open_incidents = conn.execute(
            text(
                "SELECT COUNT(*) FROM incidents i "
                "JOIN alerts a ON a.id = i.alert_id "
                f"WHERE i.status <> 'closed'{owner_incident}"
            ),
            params,
        ).scalar_one()
        pending = conn.execute(
            text(
                "SELECT COUNT(*) FROM triage_verdicts v "
                f"WHERE v.status = 'pending'{owner_verdict}"
            ),
            params,
        ).scalar_one()
    return {
        "hours": hours,
        "events_in_window": events_count,
        "new_alerts": [dict(r) for r in alerts],
        "reviews_done": [dict(r) for r in reviews],
        "incidents_opened": [dict(r) for r in incidents],
        "open_incidents": open_incidents,
        "pending_reviews": pending,
    }
# hosts and users

def list_hosts(owner_id=None):
    # per host counts from events
    # with an owner, only that owner's events
    where = "WHERE owner_id = :owner_id" if owner_id is not None else ""
    params = {"owner_id": owner_id} if owner_id is not None else {}
    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT host, COUNT(*) AS events, "
                "COUNT(*) FILTER (WHERE outcome = 'failure') AS failures, "
                "COUNT(*) FILTER (WHERE outcome = 'success') AS successes, "
                "COUNT(DISTINCT username) AS users, "
                "COUNT(DISTINCT source_ip) AS source_ips, "
                "MIN(event_time) AS first_seen, MAX(event_time) AS last_seen "
                f"FROM events {where} GROUP BY host ORDER BY host"
            ),
            params,
        ).mappings().all()
    return [dict(r) for r in rows]


def list_users(owner_id=None):
    # per user counts from events
    # with an owner, only that owner's events
    where = "WHERE username IS NOT NULL"
    params = {}
    if owner_id is not None:
        where = where + " AND owner_id = :owner_id"
        params = {"owner_id": owner_id}
    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT username, COUNT(*) AS events, "
                "COUNT(*) FILTER (WHERE outcome = 'failure') AS failures, "
                "COUNT(*) FILTER (WHERE outcome = 'success') AS successes, "
                "COUNT(DISTINCT source_ip) AS source_ips, "
                "COUNT(DISTINCT host) AS hosts, "
                "MIN(event_time) AS first_seen, MAX(event_time) AS last_seen "
                f"FROM events {where} "
                "GROUP BY username ORDER BY username"
            ),
            params,
        ).mappings().all()
    return [dict(r) for r in rows]

def latest_scan_results(owner_id=None):
    # latest scan result for each host
    # with an owner, only that owner's scans
    where = ""
    params = {}
    if owner_id is not None:
        where = "WHERE owner_id = :owner_id"
        params = {"owner_id": owner_id}
    sql = f"""
        SELECT DISTINCT ON (host) host, open_ports, scanned_at
        FROM scan_results
        {where}
        ORDER BY host, scanned_at DESC
    """
    with engine.connect() as conn:
        rows = conn.execute(text(sql), params).mappings().all()
    results = []
    for row in rows:
        results.append(
            {
                "host": row["host"],
                "open_ports": row["open_ports"],
                "scanned_at": row["scanned_at"],
            }
        )
    return results

def list_phishing_reports(owner_id=None):
    sql = text("SELECT * FROM phishing_reports ORDER BY id DESC")
    values = {}
    if owner_id is not None:
        sql = text(
            "SELECT * FROM phishing_reports "
            "WHERE owner_id = :owner_id ORDER BY id DESC"
        )
        values = {"owner_id": owner_id}
    with engine.connect() as conn:
        rows = conn.execute(sql, values).mappings()
        reports = []
        for row in rows:
            reports.append(dict(row))
    return reports

# List intel
def list_intel():
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT ip, score, reports, country, isp, checked_at FROM intel_cache ORDER BY score DESC, reports DESC")
        ).mappings().all()
    return [dict(row) for row in rows]

# save one event, returns the new id
def insert_event(event: dict, owner_id=None) -> int:
    with engine.begin() as conn:
        row = conn.execute(
            text("INSERT INTO events (event_time, host, source, event_type, username, source_ip, outcome, raw, owner_id) VALUES (:event_time, :host, :source, :event_type, :username, :source_ip, :outcome, :raw, :owner_id) RETURNING id"),
            {**event, "owner_id": owner_id},
        ).fetchone()
        return row[0]

# add the owner column to events, once
def add_owner_column() -> None:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE events ADD COLUMN IF NOT EXISTS owner_id INTEGER"))

# Add owner column to phishing reports
def add_phishing_owner_column() -> None:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE phishing_reports ADD COLUMN IF NOT EXISTS owner_id INTEGER"))

# Add owner column to scan results
def add_scan_owner_column() -> None:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE scan_results ADD COLUMN IF NOT EXISTS owner_id INTEGER"))