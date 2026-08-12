from fastapi import FastAPI, HTTPException ,Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv
import sqlite3
import os
import json

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

AD_EVENTS_FILE = os.path.join(BASE_DIR, "ad_events.jsonl")
SYSMON_EVENTS_FILE = os.path.join(BASE_DIR, "sysmon_events.jsonl")
HONEYPOT_INCIDENTS_FILE = os.path.join(
    BASE_DIR,
    "security_incidents.jsonl"
)


def read_jsonl_file(filename):
    data = []

    if not os.path.exists(filename):
        return data

    try:
        with open(filename, "r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()

                if not line:
                    continue

                try:
                    data.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    except Exception as error:
        print(f"Error reading {filename}: {error}")

    return data

load_dotenv()

API_KEY = os.getenv("SSH_API_KEY")

DATABASE = "ssh_defender.db"

app = FastAPI(
    title="SentinelX SSH Defender API",
    description="API for SSH brute-force detection and incident management",
    version="1.0.0"
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ============================================================
# DATABASE
# ============================================================

def get_database_connection():

    connection = sqlite3.connect(DATABASE)

    connection.row_factory = sqlite3.Row

    return connection


# ============================================================
# EVENT MODEL
# ============================================================

class SecurityEvent(BaseModel):

    module: str

    source_ip: str

    username: str | None = None

    domain: str | None = None

    status: str | None = None

    attempts: int = 0

    severity: str

    action: str

    ban_duration: int = 0
# ============================================================
# ROOT
# ============================================================

@app.get("/")
def root():

    return {
        "service": "SentinelX SSH Defender",
        "status": "online",
        "version": "1.0.0"
    }


# ============================================================
# HEALTH
# ============================================================

@app.get("/health")
def health():

    return {
        "status": "healthy"
    }


# ============================================================
# INCIDENTS
# ============================================================

@app.get("/incidents")
def get_incidents():

    connection = get_database_connection()

    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            timestamp,
            source_ip,
            username,
            attempts,
            severity,
            action,
            ban_duration
        FROM incidents
        ORDER BY id DESC
    """)

    incidents = cursor.fetchall()

    connection.close()

    return {
        "count": len(incidents),
        "incidents": [
            dict(row)
            for row in incidents
        ]
    }

@app.get("/incidents/latest")
def get_latest_honeypot_incidents():
    incidents = read_jsonl_file(HONEYPOT_INCIDENTS_FILE)
    return incidents[-20:]
# ============================================================
# SINGLE INCIDENT
# ============================================================

@app.get("/incidents/{incident_id}")
def get_incident(incident_id: int):

    connection = get_database_connection()

    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            timestamp,
            source_ip,
            username,
            attempts,
            severity,
            action,
            ban_duration
        FROM incidents
        WHERE id = ?
    """, (incident_id,))

    incident = cursor.fetchone()

    connection.close()

    if incident is None:

        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    return dict(incident)


# ============================================================
# RECEIVE EVENT
# ============================================================

@app.post("/events")
def receive_event(
    event: SecurityEvent,
    x_api_key: str | None = Header(default=None)
):

    verify_api_key(x_api_key)

    connection = get_database_connection()

    cursor = connection.cursor()

    cursor.execute("""
    INSERT INTO incidents (
        timestamp,
        source_ip,
        username,
        module,
        domain,
        status,
        attempts,
        severity,
        action,
        ban_duration
    )
    VALUES (
        datetime('now'),
        ?,
        ?,
        ?,
        ?,
        ?,
        ?,
        ?,
        ?,
        ?
    )
""", (
    event.source_ip,
    event.username,
    event.module,
    event.domain,
    event.status,
    event.attempts,
    event.severity,
    event.action,
    event.ban_duration
))
    connection.commit()

    incident_id = cursor.lastrowid

    connection.close()

    return {
        "status": "accepted",
        "incident_id": incident_id,
        "module": event.module
    }
def verify_api_key(
    x_api_key: str | None
):

    if not API_KEY:

        raise HTTPException(
            status_code=500,
            detail="API key is not configured"
        )

    if x_api_key != API_KEY:

        raise HTTPException(
            status_code=401,
            detail="Invalid API key"
        )

# ============================================================
# STATISTICS
# ============================================================

@app.get("/statistics")
def get_statistics():

    # =========================
    # DATABASE CONNECTION
    # =========================

    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    # =========================
    # SSH DEFENDER STATISTICS
    # =========================

    cursor.execute("""
        SELECT COUNT(*) AS total
        FROM incidents
        WHERE module IS NULL OR module = 'SSH'
    """)
    total_ssh_incidents = cursor.fetchone()["total"]

    cursor.execute("""
        SELECT COUNT(*) AS total
        FROM incidents
        WHERE (module IS NULL OR module = 'SSH')
          AND severity = 'HIGH'
    """)
    high_severity_incidents = cursor.fetchone()["total"]

    cursor.execute("""
        SELECT COUNT(*) AS total
        FROM incidents
        WHERE (module IS NULL OR module = 'SSH')
          AND action = 'BLOCKED'
    """)
    blocked_incidents = cursor.fetchone()["total"]

    cursor.execute("""
        SELECT COUNT(DISTINCT source_ip) AS total
        FROM incidents
        WHERE module IS NULL OR module = 'SSH'
    """)
    unique_attackers = cursor.fetchone()["total"]

    # =========================
    # DNS STATISTICS
    # =========================

    cursor.execute("""
        SELECT COUNT(*) AS total
        FROM incidents
        WHERE module = 'DNS'
    """)
    dns_events = cursor.fetchone()["total"]

    cursor.execute("""
        SELECT COUNT(*) AS total
        FROM incidents
        WHERE module = 'DNS'
          AND status = 'BLOCKED'
    """)
    blocked_dns_events = cursor.fetchone()["total"]

    cursor.execute("""
        SELECT COUNT(DISTINCT domain) AS total
        FROM incidents
        WHERE module = 'DNS'
          AND domain IS NOT NULL
    """)
    unique_dns_domains = cursor.fetchone()["total"]

    cursor.execute("""
        SELECT COUNT(DISTINCT source_ip) AS total
        FROM incidents
        WHERE module = 'DNS'
    """)
    unique_dns_clients = cursor.fetchone()["total"]

    conn.close()

    # =========================
    # HONEYPOT STATISTICS
    # =========================

    ad_events = read_jsonl_file(AD_EVENTS_FILE)

    sysmon_events = read_jsonl_file(
        SYSMON_EVENTS_FILE
    )

    honeypot_incidents = read_jsonl_file(
        HONEYPOT_INCIDENTS_FILE
    )

    critical_incidents = 0
    high_incidents = 0
    medium_incidents = 0
    low_incidents = 0

    for incident in honeypot_incidents:

        severity = str(
            incident.get("severity", "")
        ).upper()

        if severity == "CRITICAL":
            critical_incidents += 1

        elif severity == "HIGH":
            high_incidents += 1

        elif severity == "MEDIUM":
            medium_incidents += 1

        elif severity == "LOW":
            low_incidents += 1

    # =========================
    # COMBINED RESPONSE
    # =========================

    return {

        # SSH Defender
        "total_incidents": total_ssh_incidents,
        "high_severity_incidents": high_severity_incidents,
        "blocked_incidents": blocked_incidents,
        "unique_attackers": unique_attackers,

        # DNS Threat Intelligence
        "dns_events": dns_events,
        "blocked_dns_events": blocked_dns_events,
        "unique_dns_domains": unique_dns_domains,
        "unique_dns_clients": unique_dns_clients,

        # Honeypot
        "ad_events": len(ad_events),
        "sysmon_events": len(sysmon_events),

        "critical_incidents": critical_incidents,

        "honeypot_incidents": len(
            honeypot_incidents
        ),

        "high_honeypot_incidents": high_incidents,
        "medium_honeypot_incidents": medium_incidents,
        "low_honeypot_incidents": low_incidents
    }
# ============================================================
# DNS SECURITY EVENTS
# ============================================================

@app.get("/dns-events")
def get_dns_events():

    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            timestamp,
            source_ip,
            domain,
            status,
            severity
        FROM incidents
        WHERE module = 'DNS'
        ORDER BY id DESC
        LIMIT 50
    """)

    events = cursor.fetchall()

    connection.close()

    return {
        "events": [dict(event) for event in events]
    }

@app.get("/blocked-ips")
def get_blocked_ips():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            source_ip,
            MAX(timestamp) AS last_attack,
            MAX(attempts) AS attempts,
            MAX(severity) AS severity,
            MAX(ban_duration) AS ban_duration
        FROM incidents
        WHERE action = 'BLOCKED'
        GROUP BY source_ip
        ORDER BY last_attack DESC
    """)

    rows = cursor.fetchall()
    conn.close()

    blocked_ips = []

    for row in rows:
        blocked_ips.append({
            "source_ip": row["source_ip"],
            "last_attack": row["last_attack"],
            "attempts": row["attempts"],
            "severity": row["severity"],
            "ban_duration": row["ban_duration"]
        })

    return {
        "count": len(blocked_ips),
        "blocked_ips": blocked_ips
    }
@app.get("/events/ad")
def get_ad_events():
    return read_jsonl_file(AD_EVENTS_FILE)


@app.get("/events/sysmon")
def get_sysmon_events():
    return read_jsonl_file(SYSMON_EVENTS_FILE)


@app.get("/incidents/latest")
def get_latest_honeypot_incidents():
    incidents = read_jsonl_file(HONEYPOT_INCIDENTS_FILE)
    return incidents[-20:]
