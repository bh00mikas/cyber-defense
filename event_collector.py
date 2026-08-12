import win32evtlog
import time
import json
from datetime import datetime
import os

SERVER = "localhost"
LOG_NAME = "Security"

CONFIG_FILE = os.path.join(
    os.path.dirname(__file__),
    "config",
    "honeypot_accounts.json"
)

OUTPUT_FILE = os.path.join(
    os.path.dirname(__file__),
    "ad_events.jsonl"
)


def load_honeypot_accounts():
    with open(CONFIG_FILE, "r", encoding="utf-8") as file:
        config = json.load(file)

    return {
        account.lower()
        for account in config["honeypot_accounts"]
    }


def get_latest_events():
    hand = win32evtlog.OpenEventLog(
        SERVER,
        LOG_NAME
    )

    flags = (
        win32evtlog.EVENTLOG_BACKWARDS_READ
        | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    )

    events = win32evtlog.ReadEventLog(
        hand,
        flags,
        0
    )

    win32evtlog.CloseEventLog(hand)

    return events


def save_event(event_data):
    with open(
        OUTPUT_FILE,
        "a",
        encoding="utf-8"
    ) as file:
        file.write(
            json.dumps(event_data) + "\n"
        )


# --------------------------------------------------
# Start collector
# --------------------------------------------------

print("[+] AD Honeypot Event Collector started")
print("[+] Loading honeypot configuration...")


try:
    HONEYPOT_ACCOUNTS = load_honeypot_accounts()

    print(
        f"[+] Loaded honeypot accounts: "
        f"{', '.join(HONEYPOT_ACCOUNTS)}"
    )

except Exception as error:
    print(
        f"[!] Could not load configuration: {error}"
    )
    raise SystemExit


print("[+] Connecting to Windows Security Log...")


# --------------------------------------------------
# Find latest existing event
# --------------------------------------------------

events = get_latest_events()

if events:
    last_record = max(
        event.RecordNumber
        for event in events
    )
else:
    last_record = 0


print(
    f"[+] Starting from Event Record: {last_record}"
)

print("[+] Existing events will be ignored.")
print("[+] Waiting for NEW failed logins...")
print()


# --------------------------------------------------
# Monitor continuously
# --------------------------------------------------

while True:

    try:

        events = get_latest_events()

        for event in events:

            record_number = event.RecordNumber

            if record_number <= last_record:
                continue

            last_record = max(
                last_record,
                record_number
            )

            event_id = event.EventID & 0xFFFF

            # Only process failed logins
            if event_id != 4625:
                continue

            inserts = event.StringInserts

            if not inserts:
                continue

            try:

                username = inserts[5]
                domain = inserts[6]
                status = inserts[7]
                sub_status = inserts[9]
                logon_type = inserts[10]
                workstation = inserts[13]
                source_ip = inserts[19]
                source_port = inserts[20]

            except (IndexError, TypeError):

                print(
                    "[!] Could not parse Event 4625"
                )

                continue


            # --------------------------------------------------
            # Check honeypot account
            # --------------------------------------------------

            is_honeypot = (
                username.lower()
                in HONEYPOT_ACCOUNTS
            )


            if is_honeypot:

                event_type = (
                    "HONEYPOT_LOGIN_FAILURE"
                )

                severity = "HIGH"

            else:

                event_type = "LOGIN_FAILURE"

                severity = "MEDIUM"


            # --------------------------------------------------
            # Create structured event
            # --------------------------------------------------

            security_event = {

                "module": "AD_HONEYPOT",

                "event_type": event_type,

                "event_id": event_id,

                "record_id": record_number,

                "timestamp":
                    datetime.now().isoformat(),

                "username": username,

                "domain": domain,

                "source_ip": source_ip,

                "source_port": source_port,

                "logon_type": logon_type,

                "workstation": workstation,

                "status": status,

                "sub_status": sub_status,

                "severity": severity

            }


            # --------------------------------------------------
            # Display event
            # --------------------------------------------------

            print("=" * 70)

            print(
                "[!] NEW FAILED LOGIN DETECTED"
            )

            print(
                json.dumps(
                    security_event,
                    indent=4
                )
            )


            # --------------------------------------------------
            # Save event
            # --------------------------------------------------

            save_event(security_event)

            print(
                "[+] Event saved to ad_events.jsonl"
            )


            if is_honeypot:

                print()
                print(
                    "🚨 HONEYPOT ACCOUNT DETECTED 🚨"
                )

                print(
                    f"Account : {username}"
                )

                print(
                    "Severity: HIGH"
                )


            print("=" * 70)
            print()


        time.sleep(2)


    except Exception as error:

        print(
            f"[!] Collector error: {error}"
        )

        time.sleep(2)