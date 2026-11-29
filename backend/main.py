
import hashlib
import math

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from pydantic import BaseModel
from typing import List
from datetime import datetime, timezone
from uuid import uuid4

import database
from database import (
    check_connection,
    create_constraints,
    get_alerts
)

from workflow import investigate
from virustotal import is_configured, lookup_indicator
from threat_feeds import analyze_indicators


app = FastAPI(
    title="CYBERSHIELD",
    description="Unified Cyber Threat Intelligence Platform",
    version="1.0"
)


# CONNECT REACT FRONTEND
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "https://cybershield-38402.web.app",
        "https://cybershield-38402.firebaseapp.com",
    ],
    allow_origin_regex=(
        r"^https?://(?:localhost|127\.0\.0\.1|"
        r"10(?:\.\d{1,3}){3}|"
        r"192\.168(?:\.\d{1,3}){2}|"
        r"172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})"
        r"(:\d+)?$"
    ),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    allow_private_network=True,
)


# INDICATOR MODEL
class Indicator(BaseModel):
    type: str
    value: str


# ALERT MODEL
class Alert(BaseModel):
    type: str
    description: str = ""
    indicators: List[Indicator]


def static_malware_triage(filename: str, content_type: str, size: int, sample: bytes) -> dict:
    name = (filename or "").casefold()
    sample_lower = sample.lower()
    suspicious_strings = (
        b"powershell",
        b"cmd.exe",
        b"downloadstring",
        b"virtualalloc",
        b"wscript.shell",
        b"invoke-expression",
        b"rundll32",
        b"regsvr32",
    )
    matches = [item.decode("ascii") for item in suspicious_strings if item in sample_lower]
    has_eicar = b"eicar-standard-antivirus-test-file" in sample_lower

    is_executable = sample.startswith(b"MZ") or sample.startswith(b"\x7fELF")
    is_script = name.endswith((".js", ".py", ".vbs", ".ps1", ".bat", ".cmd", ".hta"))
    is_archive = sample.startswith((b"PK\x03\x04", b"Rar!", b"\x1f\x8b"))

    frequencies = [0] * 256
    for value in sample:
        frequencies[value] += 1
    entropy = 0.0
    if sample:
        entropy = -sum(
            (count / len(sample)) * math.log2(count / len(sample))
            for count in frequencies if count
        )

    if has_eicar:
        verdict, severity = "Malicious", "High"
        summary = "EICAR standard antivirus test signature was detected in this file."
    elif is_executable and matches:
        verdict, severity = "Suspicious", "Medium"
        summary = "Executable content plus suspicious execution or download-related strings was found."
    elif is_executable:
        verdict, severity = "Inconclusive", "Unknown"
        summary = "Executable content was detected, but no suspicious static strings were identified."
    elif matches:
        verdict, severity = "Suspicious", "Medium"
        summary = "Suspicious execution or download-related strings were found in this file."
    elif is_script or is_archive:
        verdict, severity = "Inconclusive", "Unknown"
        summary = "Script or archive content was detected. Static reputation checking is incomplete."
    elif content_type.startswith(("text/", "image/")) or name.endswith((
        ".txt", ".json", ".csv", ".md", ".html", ".css", ".jsx", ".ts", ".tsx",
        ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".docx", ".xlsx",
    )):
        verdict, severity = "No static indicators", "Low"
        summary = "No executable or suspicious malware indicators were found in this file."
    elif sample and entropy >= 7.5:
        verdict, severity = "Inconclusive", "Unknown"
        summary = "The file has high entropy, which is common for packed or encrypted content."
    else:
        verdict, severity = "Inconclusive", "Unknown"
        summary = "No definitive static malware indicators were found."

    return {
        "verdict": verdict,
        "severity": severity,
        "summary": summary,
        "executable": is_executable,
        "suspicious_strings": matches,
        "entropy": round(entropy, 2),
        "limitations": "Local static triage is not a substitute for VirusTotal or sandbox detonation.",
    }


# HOME API
@app.get("/")
def home():

    return {
        "project": "CYBERSHIELD",
        "message": "Cyber Threat Intelligence API is running",
        "status": "online"
    }


# DATABASE HEALTH API
@app.get("/health")
def health():
    if database.database_available:
        return {
            "status": "online",
            "database": "connected",
            "threat_intelligence": {
                "providers": ["OpenPhish community feed", "abuse.ch Feodo Tracker", "VirusTotal"],
                "configured": is_configured()
            }
        }
    return {
        "status": "degraded",
        "database": "disconnected",
        "threat_intelligence": {
            "providers": ["OpenPhish community feed", "abuse.ch Feodo Tracker", "VirusTotal"],
            "configured": is_configured()
        },
        "message": "API is running with in-memory storage"
    }


@app.get("/alerts")
def list_alerts(request: Request):
    user_id = request.headers.get("x-user-id") or None
    alerts = get_alerts(user_id=user_id)
    for alert in alerts:
        if not alert.get("verdict") or alert.get("verdict") == "Not checked":
            alert["verdict"] = "Historical result unavailable"
            alert["severity"] = "Unknown"
            alert["threat_intel"] = {
                "provider": "Threat intelligence",
                "verdict": "Historical result unavailable",
                "severity": "Unknown",
                "indicators": [],
                "details": "This alert was saved before reputation results were stored. Submit it again to check.",
            }
    return {
        "alerts": alerts,
        "total": len(alerts)
    }


# INITIALIZE DATABASE CONSTRAINT
@app.on_event("startup")
def startup():
    try:
        check_connection()
        create_constraints()
    except Exception:
        pass


@app.post("/malware/analyze")
async def analyze_malware(request: Request, file: UploadFile = File(...)):
    user_id = request.headers.get("x-user-id") or "default"
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    sample = bytearray()

    try:
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > 32 * 1024 * 1024:
                raise HTTPException(
                    status_code=413,
                    detail="The file exceeds the 32 MB analysis limit.",
                )
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            if len(sample) < 1024 * 1024:
                sample.extend(chunk[:1024 * 1024 - len(sample)])
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="The file could not be read.")
    finally:
        await file.close()

    sha256_value = sha256.hexdigest()
    vt_result = lookup_indicator({"type": "Hash", "value": sha256_value})
    static_triage = static_malware_triage(
        file.filename or "",
        file.content_type or "application/octet-stream",
        size,
        bytes(sample),
    )

    if vt_result["verdict"] == "Malicious" or static_triage["verdict"] == "Malicious":
        verdict, severity = "Malicious", "High"
    elif vt_result["verdict"] == "Suspicious":
        verdict, severity = "Suspicious", "Medium"
    elif vt_result["verdict"] == "No detections":
        verdict, severity = "No detections", "Low"
    elif static_triage["verdict"] == "Suspicious":
        verdict, severity = "Suspicious", "Medium"
    elif static_triage["verdict"] == "No static indicators":
        verdict, severity = "No static indicators", "Low"
    else:
        verdict, severity = "Unknown", "Unknown"

    alert = {
        "id": str(uuid4()),
        "type": "Malware file analysis",
        "description": f"Uploaded file: {file.filename or 'unnamed file'}",
        "indicators": [{"type": "SHA256", "value": sha256_value}],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "verdict": verdict,
        "severity": severity,
        "threat_intel": {
            "provider": "VirusTotal",
            "verdict": verdict,
            "severity": severity,
            "indicators": [vt_result],
            "checked_indicators": 1 if vt_result["status"] in {"reported", "no_analysis"} else 0,
            "total_indicators": 1,
        },
    }
    result = investigate(alert, user_id=user_id)

    return {
        "filename": file.filename or "unnamed file",
        "size": size,
        "content_type": file.content_type or "application/octet-stream",
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256_value,
        "verdict": verdict,
        "severity": severity,
        "virustotal": vt_result,
        "static_triage": static_triage,
        "report": result["report"],
        "related_alerts": result["related"],
        "alert": alert,
    }


@app.post("/malware/analyze-indicator")
def analyze_malware_indicator(request: Request, indicator: Indicator):
    user_id = request.headers.get("x-user-id") or "default"
    kind = indicator.type.strip().casefold()
    value = indicator.value.strip()
    if not kind or not value:
        raise HTTPException(
            status_code=400,
            detail="Indicator type and value cannot be empty.",
        )
    if kind not in {"ip", "ipv4", "ipv6", "email", "e-mail", "url", "uri", "domain", "hostname"}:
        raise HTTPException(
            status_code=400,
            detail="Choose an IP address, email address, URL, or domain.",
        )

    normalized_indicator = {"type": indicator.type.strip(), "value": value}
    assessment = analyze_indicators([normalized_indicator])
    
    alert = {
        "id": str(uuid4()),
        "type": f"{indicator.type.strip()} reputation check",
        "description": f"Checked {indicator.type.strip()}: {value}",
        "indicators": [normalized_indicator],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "verdict": assessment["verdict"],
        "severity": assessment["severity"],
        "threat_intel": assessment,
    }
    result = investigate(alert, user_id=user_id)
    
    return {
        "indicator": normalized_indicator,
        "verdict": assessment["verdict"],
        "severity": assessment["severity"],
        "result": assessment["indicators"][0],
        "threat_assessment": assessment,
        "virustotal_configured": is_configured(),
        "report": result["report"],
        "alert": alert,
    }


# ANALYZE SECURITY ALERT
@app.post("/analyze")
def analyze_alert(request: Request, data: Alert):
    user_id = request.headers.get("x-user-id") or "default"

    try:

        if not data.indicators:
            raise HTTPException(
                status_code=400,
                detail="At least one indicator is required"
            )

        if any(
            not item.type.strip() or
            not item.value.strip()
            for item in data.indicators
        ):
            raise HTTPException(
                status_code=400,
                detail="Indicator type and value cannot be empty"
            )

        alert = {

            "id": str(uuid4()),

            "type": data.type or f"{data.indicators[0].type.strip()} reputation check",

            "description": data.description,

            "indicators": [
                item.model_dump()
                for item in data.indicators
            ],

            "created_at": datetime.now(
                timezone.utc
            ).isoformat()

        }

        threat_assessment = analyze_indicators(alert["indicators"])
        alert.update({
            "verdict": threat_assessment["verdict"],
            "severity": threat_assessment["severity"],
            "threat_intel": threat_assessment,
        })
        if any(
            item["type"].strip().casefold() in {"email", "e-mail"}
            for item in alert["indicators"]
        ):
            result = {
                "report": (
                    "Email addresses are checked using their public domain only. "
                    "This request was not stored."
                ),
                "related": [],
            }
        else:
            result = investigate(alert, user_id=user_id)

        return {

            "alert_id": alert["id"],

            "report": result["report"],

            "related_alerts": result["related"],

            "total_related": len(
                result["related"]
            ),

            "severity": alert["severity"],

            "verdict": alert["verdict"],

            "threat_assessment": threat_assessment,

            "alert": {
                **alert,
                "report": result["report"],
                "related": result["related"]
            }

        }

    except HTTPException:
        raise

    except Exception:

        raise HTTPException(
            status_code=500,
            detail="Threat analysis failed. Check backend logs."
        )
