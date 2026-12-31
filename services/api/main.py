# services/api/main.py
# dashboard api endpoints
# run: uvicorn services.api.main:app --port 8001

import os
import base64, hashlib, hmac, json, time

import httpx
# Client End Import
from fastapi.responses import JSONResponse
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from services.api.updates import UPDATES
from services.agent.brain import VERDICTS
from services.agent.database import review_verdict
from services.detection.engine import run_all
from services.api.database import (
    create_incident,
    get_alert_detail,
    get_incident,
    get_incident_for_alert,
    incident_eligible,
    list_alerts,
    list_incidents,
    overview_counts,
    shift_summary,
    update_incident,
    list_hosts,
    list_users,
    latest_scan_results,
    list_phishing_reports,
    list_intel,
    insert_event,
    verdict_owned,
)

app = FastAPI(title="WatchTower Dashboard API")

# Dev

# allow the dashboard page on port 5173 (CORS)
#app.add_middleware(
#    CORSMiddleware,
#    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
#    allow_methods=["*"],
#    allow_headers=["*"],
#)

# login lock, added before CORS so a 401 keeps its CORS headers
@app.middleware("http")
async def require_login(request: Request, call_next):
    path = request.url.path
    device = path == "/ingest" and request.method == "POST" and "x-device-key" in request.headers
    if request.method == "OPTIONS" or path == "/health" or device:
        return await call_next(request)
    if token_payload(request) is None:
        return JSONResponse(status_code=401, content={"detail": "login required"})
    return await call_next(request)

# Client End
# allow the dashboard page (CORS): local ports, plus the hosted origin when set
origins = ["http://localhost:5173", "http://127.0.0.1:5173"]
if os.getenv("DASHBOARD_ORIGIN"):
    origins.append(os.getenv("DASHBOARD_ORIGIN"))
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Demo lock
@app.middleware("http")
async def demo_lock(request: Request, call_next):
    if request.method == "OPTIONS":
        return await call_next(request)
    if os.getenv("DEMO_READ_ONLY") and request.method != "GET" and request.url.path != "/ingest":
        return JSONResponse(status_code=403, content={"detail": "read only demo"})
    return await call_next(request)

# read a login token from the auth service, payload or None
def token_payload(request: Request):
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        return None
    body, _, signature = header[7:].partition(".")
    if not body or not signature:
        return None
    secret = os.getenv("AUTH_SECRET", "").encode()
    if not secret:
        return None
    expected = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature.encode(), expected.encode()):
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(body.encode()))
        if payload["exp"] < int(time.time()):
            return None
        # only known roles, each with a user
        if payload["role"] not in ("admin", "client") or payload["user_id"] is None:
            return None
    except Exception:
        return None
    return payload


# owner id when the caller is a client, else None
def client_owner(request: Request):
    payload = token_payload(request)
    if payload is None or payload.get("role") != "client":
        return None
    return payload["user_id"]

class ReviewIn(BaseModel):
    # review request body
    decision: str
    human_verdict: str | None = None


class IncidentCreateIn(BaseModel):
    # incident create request body
    alert_id: int


class IncidentUpdateIn(BaseModel):
    # incident update request body
    status: str
    notes: str | None = None


@app.get("/health")
def health():
    # api health check
    return {"status": "ok", "service": "dashboard-api"}


@app.get("/overview")
def overview(request: Request):
    # overview page counts
    return overview_counts(client_owner(request))


@app.get("/alerts")
def alerts(request: Request):
    # all alerts, each with its latest verdict
    return list_alerts(client_owner(request))


@app.get("/alerts/{alert_id}")
def alert_detail(alert_id: int, request: Request):
    # one alert detail with its incident, 404 if not found
    detail = get_alert_detail(alert_id, client_owner(request))
    if detail is None:
        raise HTTPException(status_code=404, detail="alert not found")
    detail["incident"] = get_incident_for_alert(alert_id)
    return detail

@app.post("/verdicts/{verdict_id}/review")
def review(verdict_id: int, body: ReviewIn, request: Request):
    # save an approve or correct decision for one verdict
    if body.decision not in ("approved", "corrected"):
        raise HTTPException(
            status_code=400, detail="decision must be approved or corrected"
        )
    if body.decision == "corrected" and body.human_verdict not in VERDICTS:
        raise HTTPException(
            status_code=400,
            detail="human_verdict must be one of the 3 verdict words",
        )
    # a client reviews only their own verdicts
    owner_id = client_owner(request)
    if owner_id is not None and not verdict_owned(verdict_id, owner_id):
        raise HTTPException(status_code=404, detail="verdict not found")
    saved = review_verdict(verdict_id, body.decision, body.human_verdict)
    if saved is None:
        raise HTTPException(status_code=409, detail="verdict is not pending")
    return {"reviewed": verdict_id, "decision": body.decision}


INCIDENT_STATUSES = ("open", "investigating", "closed")


@app.get("/incidents")
def incidents_list(request: Request):
    # all incidents, or only the signed-in client's incidents
    return list_incidents(client_owner(request))


@app.post("/incidents")
def incidents_create(body: IncidentCreateIn, request: Request):
    # create an incident for one alert, after the eligibility checks
    detail = get_alert_detail(body.alert_id, client_owner(request))
    if detail is None:
        raise HTTPException(status_code=404, detail="alert not found")
    if get_incident_for_alert(body.alert_id) is not None:
        raise HTTPException(status_code=409, detail="incident already exists")
    if not incident_eligible(detail):
        raise HTTPException(
            status_code=400, detail="alert is not a reviewed true positive"
        )
    return create_incident(detail)


@app.get("/incidents/{incident_id}")
def incidents_detail(incident_id: int, request: Request):
    # one incident with its alert and events
    incident = get_incident(incident_id, client_owner(request))
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    detail = get_alert_detail(incident["alert_id"])
    events = detail.pop("events", [])
    return {"incident": incident, "alert": detail, "events": events}


@app.patch("/incidents/{incident_id}")
def incidents_update(incident_id: int, body: IncidentUpdateIn, request: Request):
    # update incident status and notes
    if body.status not in INCIDENT_STATUSES:
        raise HTTPException(status_code=400, detail="invalid status")
    incident = get_incident(incident_id, client_owner(request))
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    notes = body.notes if body.notes is not None else incident["notes"]
    update_incident(incident_id, body.status, notes)
    return get_incident(incident_id, client_owner(request))

@app.get("/shift-log")
def shift_log(request: Request, hours: int = 24):
    # shift summary for the last N hours
    if hours < 1 or hours > 168:
        raise HTTPException(status_code=400, detail="hours must be 1 to 168")
    return shift_summary(hours, client_owner(request))


@app.get("/scans")
def scans(request: Request):
    # latest scan result for each host, or only the signed-in client's scans
    return latest_scan_results(client_owner(request))

# Phishing reports
@app.get("/phishing")
def phishing(request: Request):
    return list_phishing_reports(client_owner(request))

@app.get("/intel")
def intel(request: Request):
    return list_intel()

# Updates
@app.get("/updates")
def get_updates():
    return UPDATES

@app.get("/hosts")
def hosts(request: Request):
    # hosts and users lists from events, or only the signed-in client's
    return {"hosts": list_hosts(client_owner(request)), "users": list_users(client_owner(request))}

# client Door
# Event in
class EventIn(BaseModel):
    event_time: str
    host: str
    source: str
    event_type: str
    username: str
    source_ip: str
    outcome: str
    raw: str


# Device ingest@app.post("/ingest")
#def ingest(event: EventIn, request: Request):
 #   key = request.headers.get("x-device-key")
  #  if not key or key != os.getenv("DEVICE_KEY"):
   #     return JSONResponse(status_code=403, content={"detail": "bad device key"})
    #new_id = insert_event(event.model_dump())
    #return {"saved": new_id}

# Device ingest
@app.post("/ingest")
def ingest(events: list[EventIn], request: Request):
    # save a batch of device events, then run detection
    # the auth service says whose key this is, events are stamped with that owner
    device_key = request.headers.get("x-device-key", "")
    auth_url = os.getenv("AUTH_SERVICE_URL", "http://127.0.0.1:8002")
    DEVICES_SERVICE_URL = os.getenv("DEVICES_SERVICE_URL", "http://127.0.0.1:8003")
    try:
        answer = httpx.post(f"{auth_url}/device-keys/resolve", json={"device_key": device_key}, timeout=60)
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="auth service did not answer")
    if answer.status_code != 200:
        raise HTTPException(status_code=403, detail="bad device key")
    owner_id = answer.json()["owner_id"]
    saved = 0
    hosts = []
    for event in events:
        insert_event(event.model_dump(), owner_id)
        saved = saved + 1
        if event.host not in hosts:
            hosts.append(event.host)
    for host in hosts:
        try:
            httpx.post(DEVICES_SERVICE_URL + "/register", json={"owner_id": owner_id, "host": host}, timeout=10)
        except Exception:
            pass
    run_all()
    return {"saved": saved}