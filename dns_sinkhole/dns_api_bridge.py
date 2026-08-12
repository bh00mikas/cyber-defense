import json
import os
import time
import requests
from dotenv import load_dotenv

load_dotenv(
    os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..",
        ".env"
    )
)


LOG_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "dns_events.log"
)

API_URL = "http://127.0.0.1:8000/events"

# Use the same API key configured for the SentinelX API.
API_KEY = os.getenv("SSH_API_KEY")


def send_event(event):
    if not API_KEY:
        print("ERROR: SSH_API_KEY is not set.")
        return

    payload = {
        "module": "DNS",
        "source_ip": event["source_ip"],
        "domain": event["domain"],
        "status": event["status"],
        "attempts": 1,
        "severity": "HIGH" if event["status"] == "BLOCKED" else "LOW",
        "action": event["status"],
        "ban_duration": 0
    }

    try:
        response = requests.post(
            API_URL,
            json=payload,
            headers={
                "x-api-key": API_KEY
            },
            timeout=5
        )

        print(
            f"API response: {response.status_code} "
            f"{response.text}"
        )

    except requests.RequestException as error:
        print(f"Failed to send DNS event: {error}")


def process_log():
    if not os.path.exists(LOG_FILE):
        print("Waiting for dns_events.log...")
        return

    with open(LOG_FILE, "r", encoding="utf-8") as file:
        file.seek(0, 2)

        while True:
            line = file.readline()

            if not line:
                time.sleep(1)
                continue

            line = line.strip()

            if not line:
                continue

            parts = [part.strip() for part in line.split("|")]

            if len(parts) != 4:
                print(f"Skipping malformed log line: {line}")
                continue

            timestamp, source_ip, domain, status = parts

            event = {
                "timestamp": timestamp,
                "source_ip": source_ip,
                "domain": domain,
                "status": status
            }

            print(f"DNS event detected: {event}")

            send_event(event)


if __name__ == "__main__":
    process_log()
