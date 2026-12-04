# collectors/linux_live.py
# watches the auth log, sends new events to the door

import os
import socket
import time

import httpx

from services.ingest.normalize import parse_linux_auth_line

# settings from the environment
DOOR_URL = os.getenv("DOOR_URL", "https://watchtower-ancb.onrender.com/ingest")
DEVICE_KEY = os.getenv("DEVICE_KEY", "")
LOG_PATH = os.getenv("LOG_PATH", "/var/log/auth.log")
HOST_NAME = os.getenv("HOST_NAME", socket.gethostname())
POSITION_PATH = os.getenv("POSITION_PATH", "linux_live_position.txt")
WAIT_SECONDS = 60


# saved position in the log file, 0 when none
def load_position() -> int:
    try:
        with open(POSITION_PATH) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return 0


# save the position in the log file
def save_position(position: int) -> None:
    with open(POSITION_PATH, "w") as f:
        f.write(str(position))


# new events from the log file since the saved position, and the new position
def collect_new():
    position = load_position()
    if position > os.path.getsize(LOG_PATH):
        position = 0
    events = []
    with open(LOG_PATH, errors="replace") as f:
        f.seek(position)
        for line in f:
            event = parse_linux_auth_line(line, HOST_NAME)
            if event is not None:
                events.append(event.model_dump(mode="json"))
        new_position = f.tell()
    return events, new_position


# send one batch to the door, returns the saved count
def send_events(events: list) -> int:
    response = httpx.post(DOOR_URL, json=events, headers={"x-device-key": DEVICE_KEY}, timeout=300)
    response.raise_for_status()
    return response.json()["saved"]

# watch the log and send new events, forever
def main() -> None:
    print("linux live collector started")
    while True:
        events, new_position = collect_new()
        if events:
            saved = send_events(events)
            print(f"sent {len(events)}, saved {saved}")
        save_position(new_position)
        time.sleep(WAIT_SECONDS)

if __name__ == "__main__":
    main()