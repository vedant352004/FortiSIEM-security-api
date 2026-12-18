import os
import hmac

from fastapi import FastAPI, Header, HTTPException, Depends
from datetime import datetime, timezone

app = FastAPI(
    title="FortiSIEM Security Log API",
    description="Security event API for FortiSIEM onboarding practice",
    version="1.0"
)

# Read API key from Render environment variable
API_KEY = os.getenv("API_KEY")


# Verify API key received in HTTP request header
def verify_api_key(x_api_key: str = Header(default=None)):

    if not API_KEY:
        raise HTTPException(
            status_code=500,
            detail="API key is not configured on the server"
        )

    if not x_api_key or not hmac.compare_digest(x_api_key, API_KEY):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key"
        )


# Sample security events
security_events = [
    {
        "event_id": 1001,
        "timestamp": "2026-12-18T09:30:00Z",
        "event_type": "LOGIN_FAILURE",
        "username": "admin",
        "source_ip": "192.168.1.50",
        "severity": "HIGH",
        "message": "Multiple failed login attempts"
    },
    {
        "event_id": 1002,
        "timestamp": "2026-12-18T09:35:00Z",
        "event_type": "LOGIN_SUCCESS",
        "username": "user1",
        "source_ip": "192.168.1.60",
        "severity": "INFO",
        "message": "Successful user login"
    },
    {
        "event_id": 1003,
        "timestamp": "2026-12-18T09:40:00Z",
        "event_type": "PRIVILEGE_ESCALATION",
        "username": "guest",
        "source_ip": "192.168.1.70",
        "severity": "CRITICAL",
        "message": "Suspicious privilege escalation"
    },
    {
        "event_id": 1004,
        "timestamp": "2026-12-18T09:45:00Z",
        "event_type": "BRUTE_FORCE_DETECTED",
        "username": "root",
        "source_ip": "10.0.0.25",
        "severity": "CRITICAL",
        "message": "Possible SSH brute force attack"
    },
    {
        "event_id": 1005,
        "timestamp": "2026-12-18T09:50:00Z",
        "event_type": "FIREWALL_CONNECTION_BLOCKED",
        "username": "unknown",
        "source_ip": "172.16.0.15",
        "severity": "MEDIUM",
        "message": "Firewall blocked suspicious connection"
    },
    {
        "event_id": 1006,
        "timestamp": "2026-12-18T09:55:00Z",
        "event_type": "MALWARE_DETECTED",
        "username": "user2",
        "source_ip": "192.168.1.80",
        "severity": "CRITICAL",
        "message": "Malware detected on endpoint"
    },
    {
        "event_id": 1007,
        "timestamp": "2026-12-18T10:00:00Z",
        "event_type": "SUSPICIOUS_NETWORK_ACTIVITY",
        "username": "user3",
        "source_ip": "10.10.10.15",
        "severity": "HIGH",
        "message": "Unusual outbound network traffic"
    },
    {
        "event_id": 1008,
        "timestamp": "2026-12-18T10:05:00Z",
        "event_type": "USER_ACCOUNT_LOCKED",
        "username": "employee1",
        "source_ip": "192.168.1.90",
        "severity": "HIGH",
        "message": "User account locked after repeated failures"
    },
    {
        "event_id": 1009,
        "timestamp": "2026-12-18T10:10:00Z",
        "event_type": "FILE_INTEGRITY_CHANGED",
        "username": "admin",
        "source_ip": "192.168.1.50",
        "severity": "MEDIUM",
        "message": "Critical system file modification detected"
    },
    {
        "event_id": 1010,
        "timestamp": "2026-12-18T10:15:00Z",
        "event_type": "MULTIPLE_LOGIN_FAILURES",
        "username": "testuser",
        "source_ip": "203.0.113.25",
        "severity": "HIGH",
        "message": "Repeated authentication failures detected"
    }
]


# Public homepage
@app.get("/")
def home():
    return {
        "status": "online",
        "application": "FortiSIEM Security Log API"
    }


# Public health check
@app.get("/health")
def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


# Protected endpoint: Retrieve all security events
@app.get("/api/logs", dependencies=[Depends(verify_api_key)])
def get_logs():
    return {
        "events": security_events
    }


# Protected endpoint: Retrieve a specific security event
@app.get("/api/logs/{event_id}", dependencies=[Depends(verify_api_key)])
def get_log(event_id: int):

    for event in security_events:
        if event["event_id"] == event_id:
            return event

    raise HTTPException(
        status_code=404,
        detail="Event not found"
    )