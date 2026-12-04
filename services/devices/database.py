# services/devices/database.py
# devices table

import os

from dotenv import load_dotenv
from sqlalchemy import create_engine, text

load_dotenv()

POSTGRES_USER = os.getenv("POSTGRES_USER", "watchtower")
POSTGRES_PASSWORD = os.getenv("POSTGRES_PASSWORD", "watchtower")
POSTGRES_DB = os.getenv("POSTGRES_DB", "watchtower")
DATABASE_URL = f"postgresql+psycopg://{POSTGRES_USER}:{POSTGRES_PASSWORD}@localhost:5433/{POSTGRES_DB}"

# hosted database
if os.getenv("HOSTED_DATABASE_URL"):
    DATABASE_URL = os.getenv("HOSTED_DATABASE_URL").replace("postgresql://", "postgresql+psycopg://")

engine = create_engine(DATABASE_URL)


# devices table
def create_devices_table() -> None:
    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS devices (
                id SERIAL PRIMARY KEY,
                owner_id INTEGER NOT NULL,
                host TEXT NOT NULL,
                first_seen TIMESTAMPTZ DEFAULT now(),
                last_seen TIMESTAMPTZ DEFAULT now(),
                UNIQUE (owner_id, host)
            )
        """))


# Write One Device - one owner  - Write
def register_device(owner_id: int, host: str) -> int:
    with engine.begin() as conn:
        row = conn.execute(
            text("""
                INSERT INTO devices (owner_id, host)
                VALUES (:owner_id, :host)
                ON CONFLICT (owner_id, host)
                DO UPDATE SET last_seen = now()
                RETURNING id
            """),
            {"owner_id": owner_id, "host": host},
        ).fetchone()
        return row[0]


# List Devices - Read
def list_devices(owner_id=None) -> list:
    sql = "SELECT id, owner_id, host, first_seen, last_seen FROM devices"
    params = {}
    if owner_id is not None:
        sql = sql + " WHERE owner_id = :owner_id"
        params = {"owner_id": owner_id}
    sql = sql + " ORDER BY id"
    with engine.connect() as conn:
        rows = conn.execute(text(sql), params).fetchall()
        devices = []
        for row in rows:
            devices.append({"id": row[0], "owner_id": row[1], "host": row[2], "first_seen": row[3].isoformat(), "last_seen": row[4].isoformat()})
        return devices