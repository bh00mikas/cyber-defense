import subprocess
import json
import time
import os
import re
from datetime import datetime


# ============================================================
# CONFIGURATION
# ============================================================

OUTPUT_FILE = os.path.join(
    os.path.dirname(__file__),
    "sysmon_events.jsonl"
)

LOG_NAME = "Microsoft-Windows-Sysmon/Operational"
EVENT_ID = 1


# ============================================================
# READ NEW SYSMON EVENTS
# ============================================================

def get_new_sysmon_events(last_record):

    powershell_command = f"""
    Get-WinEvent -LogName '{LOG_NAME}' -FilterXPath "*[System[
        EventID=1 and EventRecordID > {last_record}
    ]]" |
    Select-Object Id,RecordId,TimeCreated,Message |
    ConvertTo-Json -Compress
    """

    try:

        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                powershell_command
            ],
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode != 0:
            return []

        output = result.stdout.strip()

        if not output:
            return []

        data = json.loads(output)

        if isinstance(data, dict):
            data = [data]

        for event in data:
            event["RecordId"] = int(
                event.get("RecordId", 0)
            )

        data.sort(
            key=lambda event: event["RecordId"]
        )

        return data

    except Exception as error:

        print(
            f"[!] Error reading Sysmon: {error}"
        )

        return []


# ============================================================
# GET LATEST EXISTING RECORD
# ============================================================

def get_latest_record():

    powershell_command = f"""
    Get-WinEvent -LogName '{LOG_NAME}' -MaxEvents 1 |
    Select-Object -ExpandProperty RecordId
    """

    try:

        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                powershell_command
            ],
            capture_output=True,
            text=True,
            timeout=15
        )

        value = result.stdout.strip()

        if value:
            return int(value)

        return 0

    except Exception as error:

        print(
            f"[!] Could not get latest Sysmon record: {error}"
        )

        return 0


# ============================================================
# EXTRACT FIELD FROM EVENT MESSAGE
# ============================================================

def extract_value(message, field):

    if not message:
        return ""

    pattern = rf"(?m)^\s*{re.escape(field)}:\s*(.*)$"

    match = re.search(
        pattern,
        message
    )

    if match:
        return match.group(1).strip()

    return ""


# ============================================================
# IGNORE OUR OWN COLLECTOR EVENTS
# ============================================================

def is_collector_event(message):

    image = extract_value(
        message,
        "Image"
    ).lower()

    command_line = extract_value(
        message,
        "CommandLine"
    ).lower()

    parent_image = extract_value(
        message,
        "ParentImage"
    ).lower()

    parent_command_line = extract_value(
        message,
        "ParentCommandLine"
    ).lower()


    # PowerShell used by our collector

    if "powershell.exe" in image:

        if (
            "get-winevent" in command_line
            or "sysmon_collector.py" in parent_command_line
        ):

            return True


    # Python collector itself

    if (
        "python.exe" in image
        and "sysmon_collector.py" in command_line
    ):

        return True


    # PowerShell directly launched by Python

    if (
        "powershell.exe" in image
        and "python.exe" in parent_image
    ):

        return True


    return False


# ============================================================
# CREATE STRUCTURED SECURITY EVENT
# ============================================================

def create_security_event(event):

    message = event.get(
        "Message",
        ""
    )


    return {

        "module": "SYSMON",

        "event_type": "PROCESS_CREATE",

        "event_id": event.get(
            "Id",
            EVENT_ID
        ),

        "record_id": event.get(
            "RecordId",
            0
        ),

        "timestamp": str(
            event.get(
                "TimeCreated",
                datetime.now().isoformat()
            )
        ),

        "image": extract_value(
            message,
            "Image"
        ),

        "process_id": extract_value(
            message,
            "ProcessId"
        ),

        "command_line": extract_value(
            message,
            "CommandLine"
        ),

        "user": extract_value(
            message,
            "User"
        ),

        "parent_image": extract_value(
            message,
            "ParentImage"
        ),

        "parent_process_id": extract_value(
            message,
            "ParentProcessId"
        ),

        "parent_command_line": extract_value(
            message,
            "ParentCommandLine"
        ),

        "integrity_level": extract_value(
            message,
            "IntegrityLevel"
        ),

        "hashes": extract_value(
            message,
            "Hashes"
        ),

        "severity": "MEDIUM"
    }


# ============================================================
# SAVE EVENT
# ============================================================

def save_event(event):

    with open(
        OUTPUT_FILE,
        "a",
        encoding="utf-8"
    ) as file:

        file.write(
            json.dumps(event)
            + "\n"
        )


# ============================================================
# START
# ============================================================

print("=" * 70)

print(
    "[+] AD HONEYPOT - SYSMON COLLECTOR"
)

print("=" * 70)

print(
    "[+] Connecting to Sysmon Operational Log..."
)


last_record = get_latest_record()


if last_record == 0:

    print(
        "[!] Could not access the Sysmon log."
    )

    raise SystemExit


print(
    "[+] Sysmon Event ID 1 access: OK"
)

print(
    f"[+] Starting from Record ID: {last_record}"
)

print(
    "[+] Existing events will be ignored."
)

print(
    "[+] Monitoring NEW Process Create events..."
)

print()


# ============================================================
# CONTINUOUS MONITORING
# ============================================================

while True:

    try:

        events = get_new_sysmon_events(
            last_record
        )


        for event in events:

            record_id = event.get(
                "RecordId",
                0
            )


            if record_id <= last_record:
                continue


            message = event.get(
                "Message",
                ""
            )


            # Ignore events generated by our collector

            if is_collector_event(message):

                last_record = record_id

                continue


            # Create structured event

            security_event = create_security_event(
                event
            )


            print("=" * 70)

            print(
                "[!] NEW SYSMON PROCESS EVENT"
            )

            print()

            print(
                json.dumps(
                    security_event,
                    indent=4
                )
            )


            save_event(
                security_event
            )


            print()

            print(
                "[+] Event saved to "
                "sysmon_events.jsonl"
            )

            print(
                "=" * 70
            )

            print()


            last_record = record_id


        time.sleep(3)


    except KeyboardInterrupt:

        print()

        print(
            "[+] Sysmon collector stopped."
        )

        break


    except Exception as error:

        print(
            f"[!] Collector error: {error}"
        )

        time.sleep(3)