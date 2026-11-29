import base64
import ipaddress
import json
import os
import re
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().with_name(".env"))

API_BASE = "https://www.virustotal.com/api/v3"
API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
REQUEST_TIMEOUT = 4


def _result(indicator: dict, status: str, verdict: str, details: str) -> dict:
    return {
        "type": indicator["type"],
        "value": indicator["value"],
        "source": "VirusTotal",
        "status": status,
        "verdict": verdict,
        "severity": "Unknown",
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "total_engines": 0,
        "details": details,
    }


def _domain_is_public(domain: str) -> bool:
    domain = domain.rstrip(".").casefold()
    if not domain or "." not in domain:
        return False
    if domain.endswith((".example", ".test", ".invalid", ".localhost", ".local", ".internal")):
        return False
    try:
        address = ipaddress.ip_address(domain)
    except ValueError:
        return bool(re.fullmatch(
            r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
            r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59}[a-z0-9])",
            domain,
        ))
    return address.is_global


def _lookup_path(indicator: dict) -> tuple[str | None, str | None]:
    kind = indicator["type"].strip().casefold()
    value = indicator["value"].strip()

    if kind in {"ip", "ipv4", "ipv6"}:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None, "Enter a valid IPv4 or IPv6 address."
        if not address.is_global:
            return None, "Private, reserved, and local IP addresses are not sent to VirusTotal."
        return f"/ip_addresses/{quote(str(address), safe=':')}", None

    if kind in {"domain", "hostname"}:
        try:
            domain = value.rstrip(".").encode("idna").decode("ascii").casefold()
        except UnicodeError:
            return None, "Enter a valid public domain name."
        if not _domain_is_public(domain):
            return None, "This is not a public domain, so it was not sent to VirusTotal."
        return f"/domains/{quote(domain, safe='.-')}", None

    if kind in {"email", "e-mail"}:
        local, separator, domain = value.rpartition("@")
        if not separator or not domain:
            return None, "Enter a valid email address."
        try:
            domain = domain.strip().rstrip(".").encode("idna").decode("ascii").casefold()
        except UnicodeError:
            return None, "The email address must use a valid public domain."
        if not _domain_is_public(domain):
            return None, "The email domain is not a public domain, so it was not sent to VirusTotal."
        return f"/domains/{quote(domain, safe='.-')}", None

    if kind in {"url", "uri"}:
        norm_val = value
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", norm_val):
            norm_val = f"https://{norm_val}"
        parsed = urlsplit(norm_val)
        if parsed.scheme.casefold() not in {"http", "https"} or not parsed.hostname:
            return None, "Enter a complete HTTP or HTTPS URL."
        if parsed.username or parsed.password:
            return None, "URLs containing embedded credentials are not sent to VirusTotal."
        host = parsed.hostname
        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_global:
                return None, "URLs with private, reserved, or local IP addresses are not sent to VirusTotal."
        except ValueError:
            if not _domain_is_public(host):
                return None, "URLs with local or reserved domains are not sent to VirusTotal."
        url_id = base64.urlsafe_b64encode(norm_val.encode("utf-8")).decode("ascii").rstrip("=")
        return f"/urls/{quote(url_id, safe='')}", None

    if kind in {"hash", "file hash", "sha256", "sha1", "md5"}:
        if not re.fullmatch(r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", value):
            return None, "Enter a valid MD5, SHA-1, or SHA-256 file hash."
        return f"/files/{value.casefold()}", None

    return None, f"VirusTotal lookups do not support indicator type '{indicator['type']}'."


def lookup_indicator(indicator: dict) -> dict:
    path, validation_error = _lookup_path(indicator)
    if validation_error:
        return _result(indicator, "not_checked", "Not checked", validation_error)

    if not API_KEY:
        return _result(
            indicator,
            "not_configured",
            "Not checked",
            "Set VIRUSTOTAL_API_KEY in backend/.env to enable reputation lookups.",
        )

    request = Request(
        f"{API_BASE}{path}",
        headers={"x-apikey": API_KEY, "accept": "application/json"},
    )
    try:
        with urlopen(request, timeout=REQUEST_TIMEOUT) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        if error.code == 404:
            return _result(
                indicator,
                "not_found",
                "Unknown",
                "VirusTotal has no existing report for this indicator; this is not a clean verdict.",
            )
        if error.code in {401, 403}:
            details = "VirusTotal rejected the API key or this account is not permitted to use the endpoint."
            status = "authentication_error"
        elif error.code == 429:
            details = "VirusTotal rate limit reached. Try again later."
            status = "rate_limited"
        else:
            details = f"VirusTotal returned HTTP {error.code}."
            status = "provider_error"
        return _result(indicator, status, "Unknown", details)
    except (TimeoutError, URLError, OSError):
        return _result(
            indicator,
            "unavailable",
            "Unknown",
            "Could not reach VirusTotal. No reputation verdict was made.",
        )
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _result(
            indicator,
            "invalid_response",
            "Unknown",
            "VirusTotal returned an unreadable response. No reputation verdict was made.",
        )

    attributes = payload.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    total = sum(int(count or 0) for count in stats.values())

    result = {
        "type": indicator["type"],
        "value": indicator["value"],
        "source": "VirusTotal",
        "status": "reported" if total else "no_analysis",
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "total_engines": total,
    }

    if not total:
        result.update({
            "verdict": "Unknown",
            "severity": "Unknown",
            "details": "VirusTotal returned no engine analysis for this indicator.",
        })
    elif malicious:
        result.update({
            "verdict": "Malicious",
            "severity": "High",
            "details": f"{malicious} of {total} VirusTotal engines flagged this indicator as malicious.",
        })
    elif suspicious:
        result.update({
            "verdict": "Suspicious",
            "severity": "Medium",
            "details": f"{suspicious} of {total} VirusTotal engines flagged this indicator as suspicious.",
        })
    else:
        result.update({
            "verdict": "No detections",
            "severity": "Low",
            "details": (
                f"No VirusTotal engines flagged this indicator as malicious or suspicious "
                f"({harmless} harmless, {undetected} undetected of {total}). "
                "This is not proof that the indicator is safe."
            ),
        })
    return result


def analyze_indicators(indicators: list[dict]) -> dict:
    results = [lookup_indicator(indicator) for indicator in indicators]
    checked = [item for item in results if item["status"] in {"reported", "no_analysis"}]

    if any(item["verdict"] == "Malicious" for item in checked):
        verdict, severity = "Malicious", "High"
    elif any(item["verdict"] == "Suspicious" for item in checked):
        verdict, severity = "Suspicious", "Medium"
    elif checked and all(item["verdict"] == "No detections" for item in checked):
        verdict, severity = "No detections", "Low"
    elif checked:
        verdict, severity = "Inconclusive", "Unknown"
    elif any(item["status"] == "not_configured" for item in results):
        verdict, severity = "Not checked", "Unknown"
    else:
        verdict, severity = "Not checked", "Unknown"

    return {
        "provider": "VirusTotal",
        "verdict": verdict,
        "severity": severity,
        "indicators": results,
        "checked_indicators": len(checked),
        "total_indicators": len(results),
    }


def is_configured() -> bool:
    return bool(API_KEY)
