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