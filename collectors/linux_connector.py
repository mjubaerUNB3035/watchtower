# collectors/linux_connector.py
import os
import re
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

DOOR_URL = os.getenv("DOOR_URL", "https://watchtower-ancb.onrender.com/ingest")
HOST_NAME = os.getenv("HOST_NAME", socket.gethostname())
LOG_PATH = Path(os.getenv("LOG_PATH", "/var/log/auth.log"))
POSITION_PATH = Path.home() / "linux_connector_position.txt"
KEY_PATH = Path.home() / "watchtower_key.txt"
WAIT_SECONDS = 60

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
ACCEPTED = re.compile(r"Accepted \S+ for (\S+) from (\S+)")


def load_device_key():
    key = os.getenv("DEVICE_KEY", "")
    if key:
        return key
    if KEY_PATH.exists():
        key = KEY_PATH.read_text().strip()
        if key:
            return key
    print("WatchTower device connector")
    print("Paste your device key from the dashboard, then press Enter.")
    key = input("Device key: ").strip()
    if key:
        KEY_PATH.write_text(key)
    return key


def read_position():
    if POSITION_PATH.exists():
        text = POSITION_PATH.read_text().strip()
        if text.isdigit():
            return int(text)
    return 0


def save_position(position):
    POSITION_PATH.write_text(str(position))


def to_event(line):
    failed = FAILED.search(line)
    accepted = ACCEPTED.search(line)
    match = failed or accepted
    if match is None:
        return None
    return {
        "event_time": datetime.now(timezone.utc).isoformat(),
        "host": HOST_NAME,
        "source": "linux_auth",
        "event_type": "login_failed" if failed else "login_success",
        "username": match.group(1),
        "source_ip": match.group(2),
        "outcome": "failure" if failed else "success",
        "raw": line.strip()[:1000],
    }


def heartbeat_event():
    return {
        "event_time": datetime.now(timezone.utc).isoformat(),
        "host": HOST_NAME,
        "source": "linux_collector",
        "event_type": "device_seen",
        "username": "",
        "source_ip": "",
        "outcome": "success",
        "raw": "linux collector heartbeat",
    }


def collect_new():
    if not LOG_PATH.exists():
        print("auth log not found:", LOG_PATH, flush=True)
        return [], read_position()
    position = read_position()
    with LOG_PATH.open("rb") as log_file:
        log_file.seek(position)
        lines = log_file.read().decode("utf-8", errors="replace").splitlines()
        new_position = log_file.tell()
    events = []
    for line in lines:
        event = to_event(line)
        if event is not None:
            events.append(event)
    return events, new_position


def send_events(events, device_key):
    response = httpx.post(
        DOOR_URL,
        json=events,
        headers={"x-device-key": device_key},
        timeout=300,
    )
    if response.status_code != 200:
        raise RuntimeError(str(response.status_code) + " " + response.text[:500])
    return response.json()["saved"]


def main():
    device_key = load_device_key()
    if not device_key:
        print("No device key. Closing.")
        return
    print("WatchTower connected. Keep this window open.")
    while True:
        events, new_position = collect_new()
        if not events:
            events = [heartbeat_event()]
        try:
            saved = send_events(events, device_key)
            print(f"sent {len(events)}, saved {saved}", flush=True)
            save_position(new_position)
        except Exception as error:
            print("send failed:", error, flush=True)
        time.sleep(WAIT_SECONDS)


if __name__ == "__main__":
    main()