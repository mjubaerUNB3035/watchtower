# collectors/windows_auth.py
import json
import os
import re
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

# settings
DEVICE_KEY = os.getenv("DEVICE_KEY", "")
DOOR_URL = os.getenv(
    "DOOR_URL", "https://watchtower-ancb.onrender.com/ingest"
)
HOST_NAME = os.getenv("HOST_NAME", socket.gethostname())
POSITION_PATH = Path(
    os.getenv("POSITION_PATH", "windows_auth_position.txt")
)
WAIT_SECONDS = 60


# read saved record id
def read_position():
    if POSITION_PATH.exists():
        text = POSITION_PATH.read_text().strip()
        if text.isdigit():
            return int(text)
    return 0


# save record id
def save_position(record_id):
    POSITION_PATH.write_text(str(record_id))


# windows login events from powershell
def read_windows_events():
    command = (
        "Get-WinEvent -FilterHashtable "
        "@{LogName='Security'; Id=4624,4625} -MaxEvents 200 | "
        "Select-Object RecordId, Id, "
        "@{Name='TimeCreated'; Expression="
        "{$_.TimeCreated.ToUniversalTime().ToString('o')}}, "
        "Message | ConvertTo-Json"
    )
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", command],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0 or not result.stdout.strip():
        print("could not read Security log. Run PowerShell as administrator.", flush=True)
        return []
    data = json.loads(result.stdout)
    if isinstance(data, dict):
        data = [data]
    return data


# one windows event to watchtower event
def to_event(item):
    message = item.get("Message", "")
    user_match = re.search(r"Account Name:\s*(\S+)", message)
    ip_match = re.search(
        r"Source Network Address:\s*(\S+)", message
    )
    username = user_match.group(1) if user_match else ""
    source_ip = ip_match.group(1) if ip_match else ""
    if source_ip in ("-", "::1", "127.0.0.1"):
        source_ip = ""
    failed = item["Id"] == 4625
    return {
        "event_time": item["TimeCreated"],
        "host": HOST_NAME,
        "source": "windows_security",
        "event_type": "login_failed" if failed else "login_success",
        "username": username,
        "source_ip": source_ip,
        "outcome": "failure" if failed else "success",
        "raw": message[:1000],
    }


# device seen event
def heartbeat_event():
    return {
        "event_time": datetime.now(timezone.utc).isoformat(),
        "host": HOST_NAME,
        "source": "windows_collector",
        "event_type": "device_seen",
        "username": "",
        "source_ip": "",
        "outcome": "success",
        "raw": "windows collector heartbeat",
    }


# send batch to door
def send_events(events):
    response = httpx.post(
        DOOR_URL,
        json=events,
        headers={"x-device-key": DEVICE_KEY},
        timeout=300,
    )
    if response.status_code != 200:
        raise RuntimeError(
            str(response.status_code) + " " + response.text[:500]
        )
    return response.json()["saved"]


# watch forever
def main():
    if not DEVICE_KEY:
        print("DEVICE_KEY is missing", flush=True)
        return
    while True:
        position = read_position()
        items = read_windows_events()
        new_items = [
            item for item in items
            if int(item["RecordId"]) > position
        ]
        new_items.sort(key=lambda item: int(item["RecordId"]))
        events = [to_event(item) for item in new_items]
        if not events:
            events = [heartbeat_event()]
        try:
            saved = send_events(events)
            print(f"sent {len(events)}, saved {saved}", flush=True)
            if new_items:
                save_position(int(new_items[-1]["RecordId"]))
        except Exception as error:
            print("send failed:", error, flush=True)
        time.sleep(WAIT_SECONDS)


if __name__ == "__main__":
    main()