# services/api/main.py
# dashboard api endpoints
# run: uvicorn services.api.main:app --port 8001

import os

# Client End Import
from fastapi.responses import JSONResponse
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from services.api.updates import UPDATES
from services.agent.brain import VERDICTS
from services.agent.database import review_verdict
from services.detection.engine import run_all
from services.api.auth import check_password, hash_password, make_token, read_token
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
    create_users_table,
    create_user,
    delete_user,
    get_user_by_email,
    get_user_by_id,
    list_accounts,
)

create_users_table()

app = FastAPI(title="WatchTower Dashboard API")

# Dev

# allow the dashboard page on port 5173 (CORS)
#app.add_middleware(
#    CORSMiddleware,
#    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
#    allow_methods=["*"],
#    allow_headers=["*"],
#)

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
    if os.getenv("DEMO_READ_ONLY") and request.method != "GET" and request.url.path not in ("/ingest", "/signup", "/login") and not request.url.path.startswith("/admin/"):
        return JSONResponse(status_code=403, content={"detail": "read only demo"})
    return await call_next(request)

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
def overview():
    # overview page counts
    return overview_counts()


@app.get("/alerts")
def alerts():
    # all alerts, each with its latest verdict
    return list_alerts()


@app.get("/alerts/{alert_id}")
def alert_detail(alert_id: int):
    # one alert detail with its incident, 404 if not found
    detail = get_alert_detail(alert_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="alert not found")
    detail["incident"] = get_incident_for_alert(alert_id)
    return detail


@app.post("/verdicts/{verdict_id}/review")
def review(verdict_id: int, body: ReviewIn):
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
    saved = review_verdict(verdict_id, body.decision, body.human_verdict)
    if saved is None:
        raise HTTPException(status_code=409, detail="verdict is not pending")
    return {"reviewed": verdict_id, "decision": body.decision}


INCIDENT_STATUSES = ("open", "investigating", "closed")


@app.get("/incidents")
def incidents_list():
    # all incidents
    return list_incidents()


@app.post("/incidents")
def incidents_create(body: IncidentCreateIn):
    # create an incident for one alert, after the eligibility checks
    detail = get_alert_detail(body.alert_id)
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
def incidents_detail(incident_id: int):
    # one incident with its alert and events
    incident = get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    detail = get_alert_detail(incident["alert_id"])
    events = detail.pop("events", [])
    return {"incident": incident, "alert": detail, "events": events}


@app.patch("/incidents/{incident_id}")
def incidents_update(incident_id: int, body: IncidentUpdateIn):
    # update incident status and notes
    if body.status not in INCIDENT_STATUSES:
        raise HTTPException(status_code=400, detail="invalid status")
    incident = get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    notes = body.notes if body.notes is not None else incident["notes"]
    update_incident(incident_id, body.status, notes)
    return get_incident(incident_id)

@app.get("/shift-log")
def shift_log(hours: int = 24):
    # shift summary for the last N hours
    if hours < 1 or hours > 168:
        raise HTTPException(status_code=400, detail="hours must be 1 to 168")
    return shift_summary(hours)

@app.get("/hosts")
def hosts():
    # hosts and users lists from events
    return {"hosts": list_hosts(), "users": list_users()}

@app.get("/scans")
def scans():
    # latest scan result for each host
    return latest_scan_results()

# Phishing reports
@app.get("/phishing")
def phishing():
    return list_phishing_reports()

@app.get("/intel")
def intel():
    return list_intel()

# Updates
@app.get("/updates")
def get_updates():
    return UPDATES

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
    key = request.headers.get("x-device-key")
    if not key or key != os.getenv("DEVICE_KEY"):
        return JSONResponse(status_code=403, content={"detail": "bad device key"})
    saved = 0
    for event in events:
        insert_event(event.model_dump())
        saved += 1
    run_all()
    return {"saved": saved}

### Accounts 

# signup body
class SignupIn(BaseModel):
    email: str
    password: str


# login body
class LoginIn(BaseModel):
    email: str
    password: str


# user from the login token, or None
def user_from_token(request: Request):
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        return None
    user_id = read_token(header[7:])
    if user_id is None:
        return None
    return get_user_by_id(user_id)


# create one client account
@app.post("/signup")
def signup(body: SignupIn):
    if get_user_by_email(body.email) is not None:
        raise HTTPException(status_code=400, detail="email already registered")
    user_id = create_user(body.email, hash_password(body.password), "client")
    return {"token": make_token(user_id), "email": body.email, "role": "client"}


# log in and get a token
@app.post("/login")
def login(body: LoginIn):
    user = get_user_by_email(body.email)
    if user is None or not check_password(body.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="bad email or password")
    return {"token": make_token(user["id"]), "email": user["email"], "role": user["role"]}


# who the token belongs to
@app.get("/me")
def me(request: Request):
    user = user_from_token(request)
    if user is None:
        raise HTTPException(status_code=401, detail="not logged in")
    return {"id": user["id"], "email": user["email"], "role": user["role"]}


# admin only, list every account
@app.get("/admin/users")
def admin_users(request: Request):
    user = user_from_token(request)
    if user is None or user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin only")
    return list_accounts()


# admin only, delete one account
@app.delete("/admin/users/{user_id}")
def admin_delete_user(user_id: int, request: Request):
    user = user_from_token(request)
    if user is None or user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin only")
    if user_id == user["id"]:
        raise HTTPException(status_code=400, detail="cannot delete your own account")
    delete_user(user_id)
    return {"deleted": user_id}