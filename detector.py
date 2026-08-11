import re
import time
import subprocess
import requests
import os
from dotenv import load_dotenv
from datetime import datetime

from database import initialize_database

# ============================================================
# CONFIGURATION
# ============================================================

LOG_FILE = "/var/log/auth.log"

THRESHOLD = 5

BAN_DURATION = 60

# False = actually block using UFW
# True = detection only
DRY_RUN = False

# Local FastAPI endpoint
API_URL = "http://127.0.0.1:8000/events"
load_dotenv()

API_KEY = os.getenv("SSH_API_KEY")

# ============================================================
# RUNTIME DATA
# ============================================================

failed_attempts = {}

blocked_ips = {}


# ============================================================
# FIREWALL
# ============================================================

def block_ip(ip):

    if DRY_RUN:

        print(
            f"[DRY RUN] Would block IP: {ip}"
        )

        blocked_ips[ip] = time.time()

        return

    try:

        subprocess.run(
            ["ufw", "deny", "from", ip],
            check=True
        )

        blocked_ips[ip] = time.time()

        print(
            f"[BLOCKED] IP {ip} blocked by UFW"
        )

    except subprocess.CalledProcessError as error:

        print(
            f"[ERROR] Failed to block {ip}: {error}"
        )


def unblock_ip(ip):

    if DRY_RUN:

        print(
            f"[DRY RUN] Would unblock IP: {ip}"
        )

        blocked_ips.pop(ip, None)

        return

    try:

        subprocess.run(
            ["ufw", "delete", "deny", "from", ip],
            check=True
        )

        blocked_ips.pop(ip, None)

        print(
            f"[UNBLOCKED] IP {ip}"
        )

    except subprocess.CalledProcessError as error:

        print(
            f"[ERROR] Failed to unblock {ip}: {error}"
        )


# ============================================================
# API COMMUNICATION
# ============================================================

def send_event_to_api(
    ip,
    username,
    attempts
):

    payload = {

        "module": "SSH",

        "source_ip": ip,

        "username": username,

        "attempts": attempts,

        "severity": "HIGH",

        "action": "BLOCKED",

        "ban_duration": BAN_DURATION

    }

    try:

        response = requests.post(
            API_URL,
            json=payload,
            headers={
                 "X-API-Key": API_KEY
            },
            timeout=5
        )

        if response.status_code == 200:

            data = response.json()

            print(
                f"[API] Incident sent successfully "
                f"(ID: {data.get('incident_id')})"
            )

        else:

            print(
                f"[API ERROR] "
                f"HTTP {response.status_code}"
            )

    except requests.RequestException as error:

        print(
            f"[API ERROR] Could not reach backend: {error}"
        )


# ============================================================
# BAN MANAGEMENT
# ============================================================

def check_expired_bans():

    current_time = time.time()

    for ip, blocked_time in list(
        blocked_ips.items()
    ):

        elapsed = (
            current_time - blocked_time
        )

        if elapsed >= BAN_DURATION:

            print(
                f"[INFO] Ban expired for {ip}"
            )

            unblock_ip(ip)

            failed_attempts[ip] = 0


# ============================================================
# ALERT
# ============================================================

def generate_alert(
    ip,
    username,
    attempts
):

    timestamp = datetime.now().isoformat()

    print()

    print("=" * 60)

    print(
        "[ALERT] SSH BRUTE-FORCE DETECTED"
    )

    print("=" * 60)

    print(
        f"Timestamp : {timestamp}"
    )

    print(
        f"Source IP : {ip}"
    )

    print(
        f"Username  : {username}"
    )

    print(
        f"Attempts  : {attempts}"
    )

    print(
        "Severity  : HIGH"
    )

    print(
        f"Action    : BLOCK for "
        f"{BAN_DURATION} seconds"
    )

    print("=" * 60)

    # --------------------------------------------------------
    # BLOCK ATTACKER
    # --------------------------------------------------------

    block_ip(ip)


    # --------------------------------------------------------
    # SEND TO FASTAPI
    # --------------------------------------------------------

    send_event_to_api(

        ip,

        username,

        attempts
    )


# ============================================================
# LOG PROCESSING
# ============================================================

def process_line(line):

    match = re.search(

        r"Failed password for "
        r"(?:invalid user )?"
        r"(\S+) from ([0-9.]+)",

        line
    )

    if not match:

        return

    username = match.group(1)

    ip = match.group(2)

    # Ignore currently blocked IPs

    if ip in blocked_ips:

        return

    # Increase counter

    failed_attempts[ip] = (
        failed_attempts.get(ip, 0) + 1
    )

    attempts = failed_attempts[ip]

    print(

        f"[FAILED SSH] "

        f"IP={ip} "

        f"USER={username} "

        f"ATTEMPTS={attempts}"

    )

    # Trigger alert exactly at threshold

    if attempts == THRESHOLD:

        generate_alert(

            ip,

            username,

            attempts
        )


# ============================================================
# LOG MONITOR
# ============================================================

def monitor_log():

    print()

    print("=" * 60)

    print(
        "       SENTINELX SSH BRUTE-FORCE DEFENDER"
    )

    print("=" * 60)

    print(
        f"[*] Log file     : {LOG_FILE}"
    )

    print(
        f"[*] Threshold    : {THRESHOLD}"
    )

    print(
        f"[*] Ban duration : {BAN_DURATION}s"
    )

    print(
        f"[*] Dry run      : {DRY_RUN}"
    )

    print(
        f"[*] API endpoint : {API_URL}"
    )

    print(
        "[*] Status       : ACTIVE"
    )

    print("=" * 60)

    print()

    try:

        with open(
            LOG_FILE,
            "r"
        ) as logfile:

            # Start from current end
            logfile.seek(0, 2)

            while True:

                line = logfile.readline()

                if line:

                    process_line(line)

                else:

                    check_expired_bans()

                    time.sleep(0.5)

    except FileNotFoundError:

        print(
            f"[ERROR] Log file not found: "
            f"{LOG_FILE}"
        )

    except PermissionError:

        print(
            "[ERROR] Permission denied "
            "reading auth.log."
        )

        print(
            "[INFO] Run the detector using sudo."
        )


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    monitor_log()

