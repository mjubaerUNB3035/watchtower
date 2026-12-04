# services/devices/main.py
# devices service endpoints
# run: uvicorn services.devices.main:app --port 8003

import os
import base64, hashlib, hmac, json, time

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from services.devices.database import create_devices_table, list_devices, register_device

create_devices_table()

app = FastAPI(title="WatchTower Devices")

# dashboard origins
origins = ["http://localhost:5173", "http://localhost:5174", "http://127.0.0.1:5173", "http://127.0.0.1:5174"]
if os.getenv("DASHBOARD_ORIGIN"):
    origins.append(os.getenv("DASHBOARD_ORIGIN"))

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_methods=["*"],
    allow_headers=["*"],
)


# register body
class RegisterIn(BaseModel):
    owner_id: int
    host: str


# read a login token from the auth service, payload or None
def token_payload(request: Request):
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        return None
    body, _, signature = header[7:].partition(".")
    if not body or not signature:
        return None
    secret = os.getenv("AUTH_SECRET", "").encode()
    expected = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(body.encode()))
        if payload["exp"] < int(time.time()):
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


@app.post("/register")
def register(body: RegisterIn):
    # write down one device for its owner, called by the gateway door
    device_id = register_device(body.owner_id, body.host)
    return {"id": device_id}


@app.get("/devices")
def devices(request: Request):
    # devices for the caller: a client sees their own, others see all
    return list_devices(client_owner(request))