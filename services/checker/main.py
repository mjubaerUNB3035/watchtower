# services/checker/main.py
import base64
import hashlib
import hmac
import json
import os
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from services.checker.checks import check_url, verdict_of

app = FastAPI()

# cors
origins = ["http://localhost:5173", "http://localhost:5174"]
dashboard_origin = os.environ.get("DASHBOARD_ORIGIN")
if dashboard_origin:
    origins.append(dashboard_origin)
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_methods=["*"],
    allow_headers=["*"],
)


# check input
class CheckIn(BaseModel):
    url: str


# read token
def token_payload(request):
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        return None
    token = header[7:]
    parts = token.split(".")
    if len(parts) != 2:
        return None
    body, signature = parts
    secret = os.environ.get("AUTH_SECRET", "")
    expected = hmac.new(
        secret.encode(), body.encode(), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        padded = body + "=" * (-len(body) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
    except Exception:
        return None
    if payload.get("exp", 0) < time.time():
        return None
    return payload


# check one website
@app.post("/check")
def check(body: CheckIn, request: Request):
    payload = token_payload(request)
    if payload is None:
        raise HTTPException(status_code=401, detail="sign in first")
    url, host, findings = check_url(body.url)
    verdict, points = verdict_of(findings)
    return {
        "url": url,
        "host": host,
        "verdict": verdict,
        "points": points,
        "findings": findings,
    }