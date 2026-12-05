# services/auth/security.py
# password hashing and login tokens

import base64
import hashlib
import hmac
import json
import os
import time

# token lifetime in seconds, 7 days
TOKEN_TTL = 7 * 24 * 3600


# hash a password with a fresh salt
def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    return salt.hex() + "$" + digest.hex()


# check a password against a stored hash
def check_password(password: str, stored: str) -> bool:
    salt_hex, digest_hex = stored.split("$")
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 100_000)
    return hmac.compare_digest(digest.hex(), digest_hex)


# secret that signs tokens
def _secret() -> bytes:
    return os.getenv("AUTH_SECRET", "").encode()


# sign one body
def _sign(body: bytes) -> str:
    return hmac.new(_secret(), body, hashlib.sha256).hexdigest()


# make a login token for one user
def make_token(user_id: int, role: str) -> str:
    payload = {"user_id": user_id, "role": role, "exp": int(time.time()) + TOKEN_TTL}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    return body + "." + _sign(body.encode())

# read a login token, its payload or None
def read_token(token: str):
    try:
        body, signature = token.split(".")
        if not hmac.compare_digest(signature, _sign(body.encode())):
            return None
        payload = json.loads(base64.urlsafe_b64decode(body.encode()))
        if payload["exp"] < int(time.time()):
            return None
        return payload
    except Exception:
        return None