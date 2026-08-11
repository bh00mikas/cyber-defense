from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import json
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

AD_FILE = os.path.join(BASE_DIR, "ad_events.jsonl")
SYSMON_FILE = os.path.join(BASE_DIR, "sysmon_events.jsonl")
INCIDENT_FILE = os.path.join(BASE_DIR, "security_incidents.jsonl")

app = FastAPI(
    title="AD Honeypot Security API",
    description="Backend API for AD Honeypot, Sysmon and Correlation Engine",
    version="1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


def read_jsonl(filename):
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


@app.get("/")
def home():
    return {
        "status": "online",
        "service": "AD Honeypot Security API",
        "version": "1.0"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy"
    }


@app.get("/events/ad")
def get_ad_events():
    return read_jsonl(AD_FILE)


@app.get("/events/sysmon")
def get_sysmon_events():
    return read_jsonl(SYSMON_FILE)


@app.get("/incidents")
def get_incidents():
    return read_jsonl(INCIDENT_FILE)


@app.get("/incidents/latest")
def get_latest_incidents():
    incidents = read_jsonl(INCIDENT_FILE)

    return incidents[-20:]


@app.get("/statistics")
def get_statistics():

    ad_events = read_jsonl(AD_FILE)
    sysmon_events = read_jsonl(SYSMON_FILE)
    incidents = read_jsonl(INCIDENT_FILE)

    critical = 0
    high = 0
    medium = 0
    low = 0

    for incident in incidents:

        severity = str(
            incident.get("severity", "")
        ).upper()

        if severity == "CRITICAL":
            critical += 1

        elif severity == "HIGH":
            high += 1

        elif severity == "MEDIUM":
            medium += 1

        elif severity == "LOW":
            low += 1

    return {
        "ad_events": len(ad_events),
        "sysmon_events": len(sysmon_events),
        "total_incidents": len(incidents),
        "critical_incidents": critical,
        "high_incidents": high,
        "medium_incidents": medium,
        "low_incidents": low
    }