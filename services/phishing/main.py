# services/phishing/main.py
# phishing service: check the connected mailbox on demand

import base64
import hashlib
import hmac
import json
import os
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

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
        expected = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return None
        payload = json.loads(base64.urlsafe_b64decode(body.encode()))
        if payload["exp"] < int(time.time()):
            return None
        return payload
    except Exception:
        return None


# check the connected mailbox now
@app.post("/check")
def check(request: Request):
    payload = token_payload(request)
    if payload is None:
        raise HTTPException(status_code=401, detail="sign in first")
    if payload["role"] != "admin":
        raise HTTPException(status_code=403, detail="email not connected yet")
    try:
        saved = pull_new()
    except Exception as error:
        raise HTTPException(status_code=502, detail="mailbox check failed: " + str(error))
    return {"saved": saved}