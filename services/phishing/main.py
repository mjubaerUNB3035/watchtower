# services/phishing/main.py
import base64
import hashlib
import hmac
import json
import os
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse

from services.phishing.database import get_connection, save_connection
from services.phishing.gmail_connect import (
    connect_url,
    exchange_code,
    pull_gmail,
    read_state,
)
from services.phishing.mailbox import pull_new

app = FastAPI()

# dashboard origins
origins = ["http://localhost:5173", "http://localhost:5174"]
dashboard_origin = os.getenv("DASHBOARD_ORIGIN")
if dashboard_origin:
    origins.append(dashboard_origin)

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_methods=["*"],
    allow_headers=["*"],
)


# read a login token, its payload or None
def token_payload(request):
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        return None
    token = header[7:]
    try:
        body, signature = token.split(".")
        secret = os.getenv("AUTH_SECRET", "").encode()
        expected = hmac.new(
            secret, body.encode(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return None
        padded = body + "=" * (-len(body) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        if payload["exp"] < int(time.time()):
            return None
        return payload
    except Exception:
        return None


# google sign in address for this client
@app.get("/connect-url")
def connect(request: Request):
    payload = token_payload(request)
    if payload is None:
        raise HTTPException(status_code=401, detail="sign in first")
    if not os.getenv("GOOGLE_CLIENT_ID"):
        raise HTTPException(
            status_code=503, detail="email connect not set up yet"
        )
    return {"url": connect_url(payload["user_id"])}


# google sends the client back here
@app.get("/oauth/callback")
def oauth_callback(code: str = "", state: str = ""):
    user_id = read_state(state)
    dashboard = os.getenv(
        "DASHBOARD_ORIGIN",
        "https://watchtower-dashboard-lyvt.onrender.com",
    )
    if user_id is None or not code:
        return RedirectResponse(dashboard + "/?email=failed")
    try:
        email, refresh_token = exchange_code(code)
        save_connection(user_id, email, refresh_token)
    except Exception:
        return RedirectResponse(dashboard + "/?email=failed")
    return RedirectResponse(dashboard + "/?email=connected")


# connected email for this client
@app.get("/connection")
def connection(request: Request):
    payload = token_payload(request)
    if payload is None:
        raise HTTPException(status_code=401, detail="sign in first")
    saved = get_connection(payload["user_id"])
    if saved is None:
        return {"connected": False, "email": None}
    return {"connected": True, "email": saved["email"]}


# check the connected mailbox now
@app.post("/check")
def check(request: Request):
    payload = token_payload(request)
    if payload is None:
        raise HTTPException(status_code=401, detail="sign in first")
    try:
        if get_connection(payload["user_id"]) is not None:
            saved = pull_gmail(payload["user_id"])
        elif payload["role"] == "admin":
            saved = pull_new()
        else:
            raise HTTPException(
                status_code=403, detail="email not connected yet"
            )
    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(
            status_code=502,
            detail="mailbox check failed: " + str(error),
        )
    return {"saved": saved}