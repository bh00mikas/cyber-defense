# SSH Defender

**SSH Defender** is a lightweight cybersecurity monitoring and defense system designed to detect and respond to SSH brute-force attacks while providing DNS-based threat interception through a local DNS sinkhole.

The project combines **SSH log monitoring, brute-force detection, automated IP blocking, DNS sinkholing, threat logging, and a web dashboard** into a single defensive security platform.

---

## Features

* SSH authentication log monitoring
* Detection of repeated failed SSH login attempts
* Brute-force attack identification
* Automated attacker IP blocking
* DNS sinkholing for malicious/suspicious domains
* DNS query logging
* Threat event tracking
* REST API for security statistics
* Web-based monitoring dashboard
* Health and statistics endpoints
* Modular architecture for extending detection capabilities

---

## System Architecture

```text
                    ┌──────────────────────┐
                    │      SSH Attacker    │
                    │  Repeated Login      │
                    │      Attempts        │
                    └──────────┬───────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │     SSH Service      │
                    │      /auth.log       │
                    └──────────┬───────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │   Log Monitor        │
                    │ Parse SSH Events     │
                    └──────────┬───────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │ Brute-Force Detector │
                    │ Count Failed Attempts│
                    └──────────┬───────────┘
                               │
                         Threshold
                          Exceeded
                               │
                               ▼
                    ┌──────────────────────┐
                    │   Response Engine    │
                    │   Block Attacker IP  │
                    └──────────────────────┘


       DNS Client
           │
           ▼
    ┌───────────────┐
    │ DNS Sinkhole  │
    └───────┬───────┘
            │
       Query Analysis
            │
      ┌─────┴─────┐
      │           │
 Malicious     Legitimate
      │           │
      ▼           ▼
 Sinkhole IP   Upstream DNS
      │           │
      └─────┬─────┘
            ▼
       DNS Response
```

---

## Attack Detection Flow

```text
SSH login attempt
       │
       ▼
Authentication fails
       │
       ▼
Failure written to SSH logs
       │
       ▼
SSH Defender monitors the log
       │
       ▼
Extract source IP
       │
       ▼
Count failed attempts
       │
       ▼
Is threshold exceeded?
       │
   ┌───┴───┐
   │       │
  No      Yes
   │       │
   ▼       ▼
Continue  Mark as
monitoring attacker
           │
           ▼
      Block IP
           │
           ▼
      Record event
           │
           ▼
      Dashboard/API
```

---

## DNS Sinkhole Flow

The DNS component acts as a defensive interception layer.

```text
Client
  │
  │ DNS Query
  ▼
DNS Sinkhole Server
  │
  ▼
Check domain
  │
  ├───────────────┐
  │               │
Blocked Domain   Unknown/Legitimate
  │               │
  ▼               ▼
Return Sinkhole  Forward query
IP               to upstream DNS
  │               │
  └───────┬───────┘
          ▼
     DNS Response
```

For a blocked domain, the DNS sinkhole prevents the client from reaching the actual destination by returning a controlled sinkhole address.

For domains that are not blocked, the server forwards the request to an upstream DNS resolver such as:

```text
8.8.8.8:53
```

---

## Project Structure

```text
ssh-defender/
│
├── dns_sinkhole/
│   └── server.py
│
├── dashboard/
│   ├── index.html
│   ├── style.css
│   └── script.js
│
├── detector/
│   └── ...
│
├── logs/
│   └── ...
│
├── api/
│   └── ...
│
├── venv/
│
├── requirements.txt
├── README.md
└── ...
```

> The exact directory structure may vary depending on the current implementation.

---

## Technologies Used

| Component           | Technology                    |
| ------------------- | ----------------------------- |
| Operating System    | Linux                         |
| Backend/API         | Python                        |
| API Framework       | FastAPI                       |
| DNS Server          | Python + `dnslib`             |
| DNS Resolution      | UDP                           |
| SSH Monitoring      | Linux SSH authentication logs |
| Frontend            | HTML, CSS, JavaScript         |
| Virtual Environment | Python `venv`                 |
| Threat Response     | Firewall/IP blocking          |
| Testing             | `curl`, SSH, DNS queries      |

---

## Installation

### 1. Clone the repository

```bash
git clone <repository-url>
cd ssh-defender
```

### 2. Create a virtual environment

```bash
python3 -m venv venv
```

### 3. Activate the environment

```bash
source venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

---

## Running the API

Start the FastAPI backend using:

```bash
uvicorn main:app --host 0.0.0.0 --port 8000
```

The API will be available at:

```text
http://127.0.0.1:8000
```

### Health Check

```bash
curl http://127.0.0.1:8000/health
```

### Statistics

```bash
curl http://127.0.0.1:8000/statistics
```

The statistics endpoint provides information about detected security events and system activity.

---

## Running the Dashboard

From the project directory:

```bash
python3 -m http.server 8080 --directory dashboard --bind 0.0.0.0
```

Then open:

```text
http://<SERVER-IP>:8080
```

The dashboard provides a visual representation of the security events collected by SSH Defender.

---

## Running the DNS Sinkhole

Start the DNS server:

```bash
python3 dns_sinkhole/server.py
```

The server listens for DNS requests and determines whether the requested domain should be:

1. Blocked and redirected to the sinkhole.
2. Forwarded to an upstream DNS resolver.

---

## DNS Resolution Logic

The DNS server follows this logic:

```text
Receive DNS request
        │
        ▼
Extract requested domain
        │
        ▼
Check blocklist
        │
   ┌────┴────┐
   │         │
 MATCH     NO MATCH
   │         │
   ▼         ▼
Sinkhole   Forward
Response   to upstream DNS
   │         │
   └────┬────┘
        ▼
Return DNS response
```

---

## Testing SSH Brute-Force Detection

A controlled test can be performed against your own SSH Defender VM.

Attempt multiple incorrect SSH logins:

```bash
ssh invaliduser@<SERVER-IP>
```

Enter an incorrect password repeatedly.

SSH authentication failures should be recorded by the operating system.

SSH Defender then:

```text
Reads SSH logs
      ↓
Identifies failed authentication
      ↓
Extracts source IP
      ↓
Tracks repeated failures
      ↓
Detects brute-force behavior
      ↓
Triggers defensive response
      ↓
Records security event
```

---

## Testing DNS Sinkholing

Query the DNS server directly:

```bash
dig @127.0.0.1 <domain>
```

or:

```bash
nslookup <domain> 127.0.0.1
```

For a blocked domain, the DNS server should return the configured sinkhole address.

For an allowed domain, the request should be forwarded to the upstream DNS resolver and the legitimate DNS response returned.

---

## API Endpoints

| Endpoint        | Method   | Purpose                              |
| --------------- | -------- | ------------------------------------ |
| `/health`       | GET      | Check whether the backend is running |
| `/statistics`   | GET      | Retrieve security statistics         |
| Other endpoints | GET/POST | Event and monitoring operations      |

---

## Security Events

SSH Defender can track events such as:

```text
SSH authentication failure
        ↓
Repeated authentication failures
        ↓
Brute-force detection
        ↓
IP blocking
        ↓
Security event logged
```

DNS events can include:

```text
DNS query received
        ↓
Domain evaluated
        ↓
Domain blocked / allowed
        ↓
Sinkhole or upstream response
        ↓
DNS event logged
```

---

## Why DNS Sinkholing?

DNS is one of the earliest points at which a system attempts to establish communication with an external service.

By inspecting DNS requests, SSH Defender can create an additional defensive control layer.

Instead of allowing a suspicious domain to resolve normally:

```text
Client → Malicious Domain → Internet
```

the sinkhole changes the flow to:

```text
Client → DNS Sinkhole → Controlled Response
```

This provides visibility into DNS activity while preventing access to domains that have been identified as malicious or unwanted.

---

## Security Model

SSH Defender follows a simple defensive pipeline:

```text
                 DETECT
                   │
                   ▼
                ANALYZE
                   │
                   ▼
                 DECIDE
                   │
                   ▼
                RESPOND
                   │
                   ▼
                 LOG
                   │
                   ▼
               VISUALIZE
```

This separation allows individual components to be improved without redesigning the entire system.

---

## Project Objectives

The primary objectives of SSH Defender are:

* Detect SSH brute-force attacks.
* Identify suspicious authentication behavior.
* Automatically respond to malicious activity.
* Intercept selected DNS requests.
* Provide visibility into DNS activity.
* Centralize security events.
* Provide real-time or near-real-time monitoring through a dashboard.
* Build a foundation for future threat-intelligence integration.

---

## Future Enhancements

Potential improvements include:

* Fail2ban-style adaptive blocking
* GeoIP-based attacker visualization
* Threat-intelligence API integration
* Machine-learning-based anomaly detection
* DNS reputation scoring
* Automatic malicious-domain ingestion
* SIEM integration
* Email/Telegram security alerts
* Attack timeline visualization
* Authentication heatmaps
* Containerized deployment using Docker
* Centralized multi-host monitoring
* IPv6 support
* HTTPS-secured dashboard/API
* Role-based dashboard authentication

---

## Disclaimer

SSH Defender is intended for **defensive security research, controlled testing, and educational purposes**.

Only test the system against machines, networks, and services that you own or have explicit authorization to assess.

---

## Author

**Bhoomika S**
**Tanmayi Prashanth**
**Bhavika Chandar**

---

## License

This project is intended for educational and research purposes. Add an appropriate open-source license if the project is released publicly.
