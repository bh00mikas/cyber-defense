from fastapi import FastAPI, HTTPException ,Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv
import sqlite3
import os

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
            ?
        )
    """, (
        event.source_ip,
        event.username,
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
def statistics():

    connection = get_database_connection()

    cursor = connection.cursor()

    # Total incidents

    cursor.execute("""
        SELECT COUNT(*)
        FROM incidents
    """)

    total_incidents = cursor.fetchone()[0]


    # High severity incidents

    cursor.execute("""
        SELECT COUNT(*)
        FROM incidents
        WHERE severity = 'HIGH'
    """)

    high_severity = cursor.fetchone()[0]


    # Total blocked incidents

    cursor.execute("""
        SELECT COUNT(*)
        FROM incidents
        WHERE action = 'BLOCKED'
    """)

    blocked_incidents = cursor.fetchone()[0]


    # Unique attacking IPs

    cursor.execute("""
        SELECT COUNT(DISTINCT source_ip)
        FROM incidents
    """)

    unique_attackers = cursor.fetchone()[0]


    # Total failed attempts

    cursor.execute("""
        SELECT COALESCE(SUM(attempts), 0)
        FROM incidents
    """)

    total_attempts = cursor.fetchone()[0]


    # Top attacking IP

    cursor.execute("""
        SELECT
            source_ip,
            COUNT(*) AS attack_count
        FROM incidents
        GROUP BY source_ip
        ORDER BY attack_count DESC
        LIMIT 1
    """)

    top_attacker = cursor.fetchone()


    connection.close()


    return {

        "total_incidents": total_incidents,

        "high_severity_incidents": high_severity,

        "blocked_incidents": blocked_incidents,

        "unique_attackers": unique_attackers,

        "total_failed_attempts": total_attempts,

        "top_attacker": (
            dict(top_attacker)
            if top_attacker
            else None
        )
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
