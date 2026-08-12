import json
import os
import time
import re
from datetime import datetime


BASE_DIR = os.path.dirname(__file__)

AD_FILE = os.path.join(BASE_DIR, "ad_events.jsonl")
SYSMON_FILE = os.path.join(BASE_DIR, "sysmon_events.jsonl")
INCIDENT_FILE = os.path.join(BASE_DIR, "security_incidents.jsonl")

CHECK_INTERVAL = 3
CORRELATION_WINDOW = 300


def load_events(filename):
    events = []

    if not os.path.exists(filename):
        return events

    try:
        with open(filename, "r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()

                if not line:
                    continue

                try:
                    events.append(json.loads(line))
                except Exception:
                    pass

    except Exception as error:
        print(f"[!] Error reading {filename}: {error}")

    return events


def parse_timestamp(value):
    if not value:
        return None

    value = str(value).strip()

    match = re.search(r"/Date\((\d+)\)/", value)

    if match:
        try:
            milliseconds = int(match.group(1))
            return datetime.fromtimestamp(milliseconds / 1000)
        except Exception:
            return None

    try:
        value = value.replace("Z", "")

        if "+" in value:
            value = value.split("+")[0]

        return datetime.fromisoformat(value)

    except Exception:
        return None


def get_record_id(event):
    try:
        return int(event.get("record_id", 0))
    except Exception:
        return 0


def is_noise_process(event):

    image = str(event.get("image", "")).lower()
    command = str(event.get("command_line", "")).lower()

    if "python.exe" in image and "sysmon_collector.py" in command:
        return True

    if "powershell.exe" in image:
        if "get-winevent" in command:
            return True

        if "sysmon_collector.py" in command:
            return True

    if "findstr.exe" in image:
        return True

    return False


def save_incident(incident):

    with open(
        INCIDENT_FILE,
        "a",
        encoding="utf-8"
    ) as file:

        file.write(
            json.dumps(incident)
            + "\n"
        )


def create_incident(ad_event, sysmon_event, difference):

    return {
        "module": "CORRELATION_ENGINE",

        "incident_type":
            "HONEYPOT_LOGIN_PROCESS_ACTIVITY",

        "severity":
            "CRITICAL",

        "timestamp":
            datetime.now().isoformat(),

        "description":
            "A failed honeypot account login "
            "was followed by new process activity "
            "within the correlation window.",

        "time_difference_seconds":
            round(difference, 2),

        "ad_event":
            ad_event,

        "sysmon_event":
            sysmon_event
    }


print("=" * 70)
print("[+] AD HONEYPOT CORRELATION ENGINE")
print("=" * 70)
print()

print("[+] Loading current events as baseline...")

existing_ad = load_events(AD_FILE)
existing_sysmon = load_events(SYSMON_FILE)


if existing_ad:
    ad_baseline = max(
        get_record_id(event)
        for event in existing_ad
    )
else:
    ad_baseline = 0


if existing_sysmon:
    sysmon_baseline = max(
        get_record_id(event)
        for event in existing_sysmon
    )
else:
    sysmon_baseline = 0


print(
    f"[+] AD baseline Record ID: {ad_baseline}"
)

print(
    f"[+] Sysmon baseline Record ID: {sysmon_baseline}"
)

print()
print("[+] Existing events will be ignored.")
print("[+] Only NEW events will be correlated.")
print()
print("[+] Correlation window: 5 minutes")
print()
print("[+] Correlation engine started.")
print("[+] Waiting for a NEW honeypot login...")
print()


processed_ad = set()
processed_sysmon = set()
generated_pairs = set()

# IMPORTANT:
# These lists keep events alive between polling cycles.
pending_ad_events = []
pending_sysmon_events = []


while True:

    try:

        ad_events = load_events(AD_FILE)
        sysmon_events = load_events(SYSMON_FILE)


        # ====================================================
        # COLLECT NEW AD EVENTS
        # ====================================================

        for event in ad_events:

            rid = get_record_id(event)

            if rid <= ad_baseline:
                continue

            if rid in processed_ad:
                continue

            processed_ad.add(rid)

            if (
                event.get("event_type")
                ==
                "HONEYPOT_LOGIN_FAILURE"
            ):

                pending_ad_events.append(event)

                print()
                print(
                    "[+] NEW HONEYPOT LOGIN "
                    "AVAILABLE FOR CORRELATION"
                )

                print(
                    "    Account:",
                    event.get(
                        "username",
                        "Unknown"
                    )
                )

                print()


        # ====================================================
        # COLLECT NEW SYSMON EVENTS
        # ====================================================

        for event in sysmon_events:

            rid = get_record_id(event)

            if rid <= sysmon_baseline:
                continue

            if rid in processed_sysmon:
                continue

            processed_sysmon.add(rid)

            if (
                event.get("event_type")
                ==
                "PROCESS_CREATE"
            ):

                if not is_noise_process(event):

                    pending_sysmon_events.append(
                        event
                    )

                    print(
                        "[+] NEW PROCESS AVAILABLE "
                        "FOR CORRELATION:",
                        event.get(
                            "image",
                            "Unknown"
                        )
                    )


        # ====================================================
        # CORRELATE PENDING EVENTS
        # ====================================================

        remaining_ad = []
        remaining_sysmon = []


        for ad_event in pending_ad_events:

            ad_time = parse_timestamp(
                ad_event.get(
                    "timestamp",
                    ""
                )
            )

            if not ad_time:
                continue


            ad_record = get_record_id(
                ad_event
            )

            matched = False


            for sysmon_event in pending_sysmon_events:

                sysmon_time = parse_timestamp(
                    sysmon_event.get(
                        "timestamp",
                        ""
                    )
                )

                if not sysmon_time:
                    continue


                sysmon_record = get_record_id(
                    sysmon_event
                )


                pair = (
                    ad_record,
                    sysmon_record
                )


                if pair in generated_pairs:
                    continue


                difference = (
                    sysmon_time
                    -
                    ad_time
                ).total_seconds()


                # Process must occur AFTER login

                if difference < 0:
                    continue


                # Must be within 5 minutes

                if difference > CORRELATION_WINDOW:
                    continue


                # ====================================================
                # INCIDENT DETECTED
                # ====================================================

                incident = create_incident(
                    ad_event,
                    sysmon_event,
                    difference
                )


                print()
                print("=" * 70)
                print(
                    "[!!!] SECURITY INCIDENT DETECTED"
                )
                print("=" * 70)
                print()

                print(
                    "Severity        : CRITICAL"
                )

                print(
                    "Incident        : "
                    "HONEYPOT_LOGIN_PROCESS_ACTIVITY"
                )

                print()

                print(
                    "Honeypot Account:",
                    ad_event.get(
                        "username",
                        "Unknown"
                    )
                )

                print(
                    "Source IP       :",
                    ad_event.get(
                        "source_ip",
                        "Unknown"
                    )
                )

                print(
                    "Workstation     :",
                    ad_event.get(
                        "workstation",
                        "Unknown"
                    )
                )

                print()

                print(
                    "Process         :",
                    sysmon_event.get(
                        "image",
                        "Unknown"
                    )
                )

                print(
                    "Command Line    :",
                    sysmon_event.get(
                        "command_line",
                        "Unknown"
                    )
                )

                print(
                    "Parent Process  :",
                    sysmon_event.get(
                        "parent_image",
                        "Unknown"
                    )
                )

                print()

                print(
                    "Time Difference :",
                    round(
                        difference,
                        2
                    ),
                    "seconds"
                )

                print()

                print(
                    "[!] Reason:"
                )

                print(
                    "Failed honeypot login followed "
                    "by new process activity "
                    "within 5 minutes."
                )

                print()

                save_incident(
                    incident
                )

                generated_pairs.add(
                    pair
                )

                print(
                    "[+] Incident saved to:"
                )

                print(
                    "    security_incidents.jsonl"
                )

                print()

                print("=" * 70)
                print()

                matched = True

                break


            if not matched:

                # Keep AD event for the next polling cycle
                remaining_ad.append(ad_event)


        # ====================================================
        # KEEP UNMATCHED SYSMON EVENTS
        # ====================================================

        for sysmon_event in pending_sysmon_events:

            sysmon_time = parse_timestamp(
                sysmon_event.get(
                    "timestamp",
                    ""
                )
            )

            if not sysmon_time:
                continue


            sysmon_record = get_record_id(
                sysmon_event
            )

            already_used = False


            for pair in generated_pairs:

                if pair[1] == sysmon_record:

                    already_used = True
                    break


            if not already_used:

                remaining_sysmon.append(
                    sysmon_event
                )


        pending_ad_events = remaining_ad
        pending_sysmon_events = remaining_sysmon


        # ====================================================
        # REMOVE OLD PENDING EVENTS
        # ====================================================

        now = datetime.now()


        fresh_ad = []

        for event in pending_ad_events:

            event_time = parse_timestamp(
                event.get(
                    "timestamp",
                    ""
                )
            )

            if event_time:

                age = (
                    now - event_time
                ).total_seconds()

                if age <= CORRELATION_WINDOW:

                    fresh_ad.append(event)


        fresh_sysmon = []

        for event in pending_sysmon_events:

            event_time = parse_timestamp(
                event.get(
                    "timestamp",
                    ""
                )
            )

            if event_time:

                age = (
                    now - event_time
                ).total_seconds()

                if age <= CORRELATION_WINDOW:

                    fresh_sysmon.append(event)


        pending_ad_events = fresh_ad
        pending_sysmon_events = fresh_sysmon


        time.sleep(
            CHECK_INTERVAL
        )


    except KeyboardInterrupt:

        print()
        print(
            "[+] Correlation engine stopped."
        )

        break


    except Exception as error:

        print()
        print(
            "[!] Correlation error:",
            error
        )

        time.sleep(
            CHECK_INTERVAL
        )