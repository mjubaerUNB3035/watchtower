# services/phishing/gmail_connect.py
import base64
import hashlib
import hmac
import os
import time
from urllib.parse import urlencode

import httpx
from sqlalchemy import text

from services.phishing.checks import run_checks
from services.phishing.database import (
    create_table,
    engine,
    get_blocked_senders,
    get_connection,
    report_exists_for_owner,
    save_report,
    save_verdict,
)
from services.phishing.mailbox import parse_email

# google addresses
AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
GMAIL_URL = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
SCOPE = "openid email https://www.googleapis.com/auth/gmail.readonly"


# redirect address
def redirect_uri():
    return os.getenv(
        "GOOGLE_REDIRECT_URI",
        "https://watchtower-phishing.onrender.com/oauth/callback",
    )


# signed state
def make_state(user_id):
    body = str(user_id) + "." + str(int(time.time()) + 600)
    secret = os.getenv("AUTH_SECRET", "").encode()
    signature = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()
    return body + "." + signature


# read signed state
def read_state(state):
    try:
        user_id, expires, signature = state.split(".")
        body = user_id + "." + expires
        secret = os.getenv("AUTH_SECRET", "").encode()
        expected = hmac.new(
            secret, body.encode(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return None
        if int(expires) < int(time.time()):
            return None
        return int(user_id)
    except Exception:
        return None


# google sign in address
def connect_url(user_id):
    params = {
        "client_id": os.getenv("GOOGLE_CLIENT_ID", ""),
        "redirect_uri": redirect_uri(),
        "response_type": "code",
        "scope": SCOPE,
        "access_type": "offline",
        "prompt": "consent",
        "state": make_state(user_id),
    }
    return AUTH_URL + "?" + urlencode(params)


# exchange code for refresh token
def exchange_code(code):
    response = httpx.post(TOKEN_URL, data={
        "code": code,
        "client_id": os.getenv("GOOGLE_CLIENT_ID", ""),
        "client_secret": os.getenv("GOOGLE_CLIENT_SECRET", ""),
        "redirect_uri": redirect_uri(),
        "grant_type": "authorization_code",
    }, timeout=30)
    response.raise_for_status()
    tokens = response.json()
    refresh_token = tokens.get("refresh_token")
    if not refresh_token:
        raise RuntimeError("google did not return a refresh token")
    info = httpx.get(USERINFO_URL, headers={
        "Authorization": "Bearer " + tokens["access_token"],
    }, timeout=30)
    info.raise_for_status()
    return info.json()["email"], refresh_token


# fresh access token
def access_token(refresh_token):
    response = httpx.post(TOKEN_URL, data={
        "refresh_token": refresh_token,
        "client_id": os.getenv("GOOGLE_CLIENT_ID", ""),
        "client_secret": os.getenv("GOOGLE_CLIENT_SECRET", ""),
        "grant_type": "refresh_token",
    }, timeout=30)
    response.raise_for_status()
    return response.json()["access_token"]


# verdict from red flag count
def judge(findings):
    count = len(findings)
    if count <= 1:
        return "safe", 90, "No strong phishing signs found."
    if count <= 3:
        return "suspicious", 60, "Some warning signs. Check sender before clicking."
    return "phishing", 90, "Many warning signs. Do not click links."


# judge old unjudged reports for this owner
def judge_unjudged(owner_id):
    with engine.connect() as connection:
        rows = connection.execute(text("""
            SELECT id, findings FROM phishing_reports
            WHERE owner_id = :owner_id AND verdict IS NULL
        """), {"owner_id": owner_id}).mappings().all()
    for row in rows:
        findings = row["findings"] or []
        verdict, confidence, summary = judge(findings)
        save_verdict(row["id"], verdict, confidence, summary)


# pull newest gmail for one client
def pull_gmail(owner_id, limit=10):
    connection = get_connection(owner_id)
    if connection is None:
        raise RuntimeError("email not connected yet")
    create_table()
    judge_unjudged(owner_id)
    blocked = get_blocked_senders()
    headers = {
        "Authorization": "Bearer " + access_token(
            connection["refresh_token"]
        ),
    }
    listing = httpx.get(GMAIL_URL, headers=headers, params={
        "labelIds": "INBOX",
        "maxResults": limit,
    }, timeout=30)
    listing.raise_for_status()
    saved = 0
    for item in listing.json().get("messages", []):
        message = httpx.get(
            GMAIL_URL + "/" + item["id"],
            headers=headers,
            params={"format": "raw"},
            timeout=30,
        )
        message.raise_for_status()
        raw = base64.urlsafe_b64decode(message.json()["raw"])
        email = parse_email(raw)
        if report_exists_for_owner(email["message_id"], owner_id):
            continue
        findings = run_checks(email, blocked)
        report_id = save_report(email, findings, owner_id=owner_id)
        verdict, confidence, summary = judge(findings)
        save_verdict(report_id, verdict, confidence, summary)
        saved += 1
    return saved