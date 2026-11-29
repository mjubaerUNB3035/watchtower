# services/auth/main.py
# auth service endpoints
# run: uvicorn services.auth.main:app --port 8002

import os

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from services.auth.database import (
    create_user,
    create_users_table,
    delete_user,
    get_user_by_email,
    get_user_by_id,
    list_accounts,
)
from services.auth.security import check_password, hash_password, make_token, read_token

create_users_table()

app = FastAPI(title="WatchTower Auth")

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