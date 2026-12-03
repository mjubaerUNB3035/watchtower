# services/auth/database.py
# users table for the auth service

import os

from dotenv import load_dotenv
from sqlalchemy import create_engine, text

load_dotenv()

POSTGRES_USER = os.getenv("POSTGRES_USER", "watchtower")
POSTGRES_PASSWORD = os.getenv("POSTGRES_PASSWORD", "watchtower")
POSTGRES_DB = os.getenv("POSTGRES_DB", "watchtower")
DATABASE_URL = f"postgresql+psycopg://{POSTGRES_USER}:{POSTGRES_PASSWORD}@localhost:5433/{POSTGRES_DB}"

# hosted database Customer side
if os.getenv("HOSTED_DATABASE_URL"):
    DATABASE_URL = os.getenv("HOSTED_DATABASE_URL").replace("postgresql://", "postgresql+psycopg://")

engine = create_engine(DATABASE_URL)


# users table
def create_users_table() -> None:
    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'client',
                created_at TIMESTAMPTZ DEFAULT now()
            )
        """))


# create one user, returns the new id
def create_user(email: str, password_hash: str, role: str = "client") -> int:
    with engine.begin() as conn:
        row = conn.execute(
            text("INSERT INTO users (email, password_hash, role) VALUES (:email, :password_hash, :role) RETURNING id"),
            {"email": email, "password_hash": password_hash, "role": role},
        ).fetchone()
        return row[0]


# find one user by email
def get_user_by_email(email: str):
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT id, email, password_hash, role FROM users WHERE email = :email"),
            {"email": email},
        ).fetchone()
        if row is None:
            return None
        return {"id": row[0], "email": row[1], "password_hash": row[2], "role": row[3]}


# find one user by id
def get_user_by_id(user_id: int):
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT id, email, password_hash, role FROM users WHERE id = :id"),
            {"id": user_id},
        ).fetchone()
        if row is None:
            return None
        return {"id": row[0], "email": row[1], "password_hash": row[2], "role": row[3]}


# list all accounts for the admin, no password hashes
def list_accounts() -> list:
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT id, email, role, created_at FROM users ORDER BY id")).fetchall()
        accounts = []
        for row in rows:
            accounts.append({"id": row[0], "email": row[1], "role": row[2], "created_at": row[3].isoformat()})
        return accounts


# delete one user
def delete_user(user_id: int) -> None:
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM users WHERE id = :id"), {"id": user_id})


# device keys table
def create_device_keys_table() -> None:
    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS device_keys (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL,
                key_hash TEXT UNIQUE NOT NULL,
                created_at TIMESTAMPTZ DEFAULT now()
            )
        """))


# save one device key hash for a user, returns the new id
def save_device_key(user_id: int, key_hash: str) -> int:
    with engine.begin() as conn:
        row = conn.execute(
            text("INSERT INTO device_keys (user_id, key_hash) VALUES (:user_id, :key_hash) RETURNING id"),
            {"user_id": user_id, "key_hash": key_hash},
        ).fetchone()
        return row[0]


# owner of one device key hash, or None
def owner_of_device_key(key_hash: str):
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT user_id FROM device_keys WHERE key_hash = :key_hash"),
            {"key_hash": key_hash},
        ).fetchone()
        if row is None:
            return None
        return row[0]