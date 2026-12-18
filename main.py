import os
import hmac

from fastapi import FastAPI, Header, HTTPException
from datetime import datetime, timezone

app = FastAPI(
    title="FortiSIEM Security Log API",
    description="Security event API for FortiSIEM onboarding practice",
    version="1.0"
)

# Read the API key from an environment variable
API_KEY = os.getenv("API_KEY")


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


@app.get("/")
def home():
    return {
        "status": "online",
        "application": "FortiSIEM Security Log API"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/api/logs", dependencies=[verify_api_key])
def get_logs():
    return {
        "events": security_events
    }


@app.get("/api/logs/{event_id}", dependencies=[verify_api_key])
def get_log(event_id: int):
    for event in security_events:
        if event["event_id"] == event_id:
            return event

    return {"error": "Event not found"}