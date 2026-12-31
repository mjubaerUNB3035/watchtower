# tests for gateway login, no database needed

import base64
import hashlib
import hmac
import json
import time

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from services.api import main

SECRET = "test-only-secret"
client = TestClient(main.app, raise_server_exceptions=False)

# every route except /health, path ids filled with 1
PROTECTED = [
    (method, route.path.replace("{alert_id}", "1").replace("{verdict_id}", "1").replace("{incident_id}", "1"))
    for route in main.app.routes
    if isinstance(route, APIRoute) and route.path != "/health"
    for method in sorted(route.methods)
]


@pytest.fixture(autouse=True)
def setup(monkeypatch):
    monkeypatch.setenv("AUTH_SECRET", SECRET)
    monkeypatch.delenv("DEMO_READ_ONLY", raising=False)
    # nothing here may touch a real database
    for name in ("overview_counts", "shift_summary"):
        monkeypatch.setattr(main, name, lambda *a: {})
    for name in ("list_alerts", "list_incidents", "list_hosts", "list_users",
                 "latest_scan_results", "list_phishing_reports", "list_intel"):
        monkeypatch.setattr(main, name, lambda *a: [])
    for name in ("get_alert_detail", "get_incident", "get_incident_for_alert", "review_verdict"):
        monkeypatch.setattr(main, name, lambda *a: None)


# sign a token the way the auth service does
def token(user_id=1, role="client", secret=SECRET, ttl=60):
    payload = {"user_id": user_id, "role": role, "exp": int(time.time()) + ttl}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    return body + "." + hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()


def bearer(value):
    return {"Authorization": "Bearer " + value}


@pytest.mark.parametrize("method,path", PROTECTED + [("GET", "/docs"), ("GET", "/openapi.json")])
def test_no_token_gives_401(method, path):
    assert client.request(method, path).status_code == 401


@pytest.mark.parametrize("value", [
    token(secret="wrong-secret"),
    token(ttl=-60),
    token(role="guest"),
    "junk",
    "abc.def",
])
def test_bad_token_gives_401(value):
    assert client.get("/alerts", headers=bearer(value)).status_code == 401


def test_non_ascii_signature_gives_401():
    headers = {"Authorization": "Bearer abc.é".encode("latin-1")}
    assert client.get("/alerts", headers=headers).status_code == 401


def test_empty_secret_accepts_no_token(monkeypatch):
    monkeypatch.setenv("AUTH_SECRET", "")
    assert client.get("/alerts", headers=bearer(token(secret=""))).status_code == 401


def test_health_stays_open():
    assert client.get("/health").status_code == 200


def test_preflight_stays_open():
    answer = client.options("/alerts", headers={
        "Origin": "http://localhost:5173",
        "Access-Control-Request-Method": "GET",
    })
    assert answer.status_code == 200


def test_401_keeps_cors_header():
    answer = client.get("/alerts", headers={"Origin": "http://localhost:5173"})
    assert answer.status_code == 401
    assert answer.headers["access-control-allow-origin"] == "http://localhost:5173"


def test_ingest_without_device_key_gives_401():
    assert client.post("/ingest", json=[]).status_code == 401


def test_ingest_with_device_key_reaches_key_check(monkeypatch):
    class Refused:
        status_code = 403

    monkeypatch.setattr(main.httpx, "post", lambda *a, **k: Refused())
    answer = client.post("/ingest", json=[], headers={"x-device-key": "wrong"})
    assert answer.status_code == 403
    assert answer.json()["detail"] == "bad device key"


def test_client_cannot_review_another_owners_verdict(monkeypatch):
    written = []
    monkeypatch.setattr(main, "verdict_owned", lambda verdict_id, owner_id: False, raising=False)
    monkeypatch.setattr(main, "review_verdict", lambda *a: written.append(a) or 1)
    answer = client.post("/verdicts/5/review", json={"decision": "approved"}, headers=bearer(token(user_id=2)))
    assert answer.status_code == 404
    assert written == []


def test_client_reviews_own_verdict(monkeypatch):
    asked = []
    monkeypatch.setattr(main, "verdict_owned", lambda *a: asked.append(a) or True, raising=False)
    monkeypatch.setattr(main, "review_verdict", lambda *a: 5)
    answer = client.post("/verdicts/5/review", json={"decision": "approved"}, headers=bearer(token(user_id=2)))
    assert answer.status_code == 200
    assert asked == [(5, 2)]


def test_client_cannot_create_incident_on_another_owners_alert(monkeypatch):
    created = []
    reviewed = {"id": 9, "review_status": "approved", "verdict": "true_positive",
                "rule_name": "r", "source_ip": "s"}
    # owner 1 holds the alert; no owner means no filter
    monkeypatch.setattr(main, "get_alert_detail",
                        lambda alert_id, owner_id=None: reviewed if owner_id in (None, 1) else None)
    monkeypatch.setattr(main, "create_incident", lambda alert: created.append(alert) or {"id": 1})
    answer = client.post("/incidents", json={"alert_id": 9}, headers=bearer(token(user_id=2)))
    assert answer.status_code == 404
    assert created == []


def test_admin_is_not_filtered(monkeypatch):
    asked = []
    monkeypatch.setattr(main, "list_alerts", lambda owner_id=None: asked.append(owner_id) or [])
    assert client.get("/alerts", headers=bearer(token(role="admin"))).status_code == 200
    assert asked == [None]
