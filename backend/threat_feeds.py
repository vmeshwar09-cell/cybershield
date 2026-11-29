import ipaddress
import re
import time
from datetime import datetime, timezone
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from virustotal import is_configured, lookup_indicator
from mail_checker import validate_email, check_host_resolution

OPENPHISH_URL = "https://openphish.com/feed.txt"
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
FEED_TIMEOUT_SECONDS = 2
FEED_MAX_BYTES = 12_000_000
FEED_CACHE_SECONDS = 900
FEODO_MAX_AGE_DAYS = 30

_feed_cache: dict[str, tuple[float, set[str] | None, dict]] = {}


def _download_feed(url: str) -> set[str] | None:
    cached = _feed_cache.get(url)
    if cached and time.monotonic() - cached[0] < FEED_CACHE_SECONDS:
        return cached[1]

    request = Request(
        url,
        headers={"User-Agent": "CyberShield-Indicator-Checker/1.0"},
    )
    try:
        with urlopen(request, timeout=FEED_TIMEOUT_SECONDS) as response:
            last_modified = response.headers.get("Last-Modified")
            body = response.read(FEED_MAX_BYTES + 1)
        if len(body) > FEED_MAX_BYTES:
            raise ValueError("Threat feed exceeded the configured size limit.")
        decoded_body = body.decode("utf-8")
        values = {
            line.strip()
            for line in decoded_body.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        if not values:
            values = None
        declared_update = re.search(
            r"^\s*#\s*Last updated:\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC)",
            decoded_body,
            flags=re.IGNORECASE | re.MULTILINE,
        )
        metadata = {
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
            "updated_at": declared_update.group(1) if declared_update else None,
            "last_modified": last_modified,
        }
    except (
        HTTPError,
        URLError,
        TimeoutError,
        OSError,
        HTTPException,
        UnicodeDecodeError,
        ValueError,
    ):
        values = None
        metadata = {}

    _feed_cache[url] = (time.monotonic(), values, metadata)
    return values


def _feed_metadata(url: str) -> dict:
    cached = _feed_cache.get(url)
    return cached[2] if cached else {}


def _source_timestamps(sources: list[tuple[str, str]]) -> dict[str, dict]:
    result = {}
    for name, url in sources:
        metadata = _feed_metadata(url)
        if metadata:
            result[name] = metadata
    return result


def _feodo_feed_is_fresh() -> bool:
    updated_at = _feed_metadata(FEODO_URL).get("updated_at")
    if not updated_at:
        return False
    try:
        updated = datetime.strptime(
            updated_at, "%Y-%m-%d %H:%M:%S UTC"
        ).replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    age = datetime.now(timezone.utc) - updated
    return 0 <= age.days <= FEODO_MAX_AGE_DAYS


def _public_indicator(indicator: dict) -> tuple[str | None, str | None]:
    kind = indicator["type"].strip().casefold()
    value = indicator["value"].strip()

    if kind in {"email", "e-mail"}:
        local, separator, domain = value.rpartition("@")
        if (
            not separator
            or not local
            or len(local) > 64
            or len(value) > 254
            or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+", local)
            or local.startswith(".")
            or local.endswith(".")
            or ".." in local
        ):
            return None, "Enter a valid email address."
        host, validation_error = _public_indicator({"type": "domain", "value": domain})
        if validation_error:
            return None, "The email address must use a valid public domain."
        return host, None

    if kind in {"ip", "ipv4", "ipv6"}:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None, "Enter a valid IPv4 or IPv6 address."
        if not address.is_global:
            return None, "Private, reserved, and local IP addresses are not queried."
        return str(address), None

    if kind in {"domain", "hostname"}:
        try:
            host = value.rstrip(".").encode("idna").decode("ascii").casefold()
        except UnicodeError:
            return None, "Enter a valid public domain name."
        if (
            not re.fullmatch(
                r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59}[a-z0-9])",
                host,
            )
            or host.endswith(
                (".example", ".test", ".invalid", ".localhost", ".local", ".internal")
            )
        ):
            return None, "This is not a public domain and was not queried."
        return host, None

    if kind in {"url", "uri"}:
        norm_val = value
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", norm_val):
            norm_val = f"https://{norm_val}"
        parsed = urlsplit(norm_val)
        if parsed.scheme.casefold() not in {"http", "https"} or not parsed.hostname:
            return None, "Enter a complete HTTP or HTTPS URL."
        if parsed.username or parsed.password:
            return None, "URLs containing embedded credentials are not queried."
        host = parsed.hostname.rstrip(".").casefold()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            try:
                host = host.encode("idna").decode("ascii").casefold()
            except UnicodeError:
                return None, "Enter a valid public domain name."
            if (
                not re.fullmatch(
                    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59}[a-z0-9])",
                    host,
                )
                or host.endswith(
                    (".example", ".test", ".invalid", ".localhost", ".local", ".internal")
                )
            ):
                return None, "This URL uses a local or reserved domain and was not queried."
        else:
            if not address.is_global:
                return None, "URLs using private, reserved, or local IPs are not queried."
            host = str(address)
        return host, None

    if kind in {"hash", "file hash", "sha256", "sha1", "md5"}:
        return value, None

    return None, f"Indicator type '{indicator['type']}' is not supported."


def _openphish_match(indicator: dict, host: str, entries: set[str]) -> str | None:
    value = indicator["value"].strip()
    kind = indicator["type"].strip().casefold()
    candidate_host = host

    if kind in {"url", "uri"}:
        candidate = value
    elif kind in {"domain", "hostname"}:
        candidate = None
    else:
        candidate = None

    for entry in entries:
        parsed = urlsplit(entry)
        feed_host = (parsed.hostname or "").rstrip(".").casefold()
        if candidate and entry.rstrip("/") == candidate.rstrip("/"):
            return "Exact URL appears in the OpenPhish community feed."
        if feed_host and (candidate_host == feed_host or candidate_host.endswith(f".{feed_host}")):
            if kind in {"email", "e-mail"}:
                return f"Email address domain {candidate_host} appears in an OpenPhish-listed phishing URL."
            return f"Host {candidate_host} appears in an OpenPhish-listed phishing URL."
    return None


def _feed_result(indicator: dict) -> dict:
    kind = indicator["type"].strip().casefold()
    host, validation_error = _public_indicator(indicator)
    if validation_error:
        is_private_ip = "private, reserved," in validation_error.casefold()
        return {
            "type": indicator["type"],
            "value": indicator["value"],
            "verdict": "Private Network (Not Malicious)" if is_private_ip else "Check unavailable",
            "severity": "Low" if is_private_ip else "Unknown",
            "status": "not_eligible",
            "sources": [],
            "details": (
                f"{indicator['value']} is a private/local network address (internal LAN or loopback). "
                "Private network IPs are not routed on the public internet and are not flagged as external threats."
                if is_private_ip
                else validation_error
            ),
            "checked_at": None,
        }

    sources = []
    match_reasons = []
    attempted = 0
    successful = 0
    source_urls = []
    stale_sources = []

    if kind in {"ip", "ipv4", "ipv6"}:
        attempted += 1
        feodo_entries = _download_feed(FEODO_URL)
        if feodo_entries and not any(
            _is_ip_entry(entry) for entry in feodo_entries
        ):
            feodo_entries = None
        if feodo_entries is not None:
            source_name = "abuse.ch Feodo Tracker"
            sources.append(source_name)
            source_urls.append((source_name, FEODO_URL))
            if not _feodo_feed_is_fresh():
                stale_sources.append(source_name)
            else:
                successful += 1
            if (
                source_name not in stale_sources
                and host in {entry for entry in feodo_entries if _is_ip_entry(entry)}
            ):
                match_reasons.append("IP is listed by abuse.ch Feodo Tracker as botnet C2.")

    if kind in {"domain", "hostname", "url", "uri", "email", "e-mail"}:
        attempted += 1
        openphish_entries = _download_feed(OPENPHISH_URL)
        if openphish_entries and not any(
            _is_http_url(entry) for entry in openphish_entries
        ):
            openphish_entries = None
        if openphish_entries is not None:
            successful += 1
            source_name = "OpenPhish community feed"
            sources.append(source_name)
            source_urls.append((source_name, OPENPHISH_URL))
            reason = _openphish_match(indicator, host, openphish_entries)
            if reason:
                match_reasons.append(reason)

    if match_reasons:
        return {
            "type": indicator["type"],
            "value": indicator["value"],
            "verdict": "Malicious",
            "severity": "High",
            "status": "listed",
            "sources": sources,
            "source_timestamps": _source_timestamps(source_urls),
            "malicious": True,
            "details": " ".join(match_reasons),
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    if successful:
        return {
            "type": indicator["type"],
            "value": indicator["value"],
            "verdict": "No known threat match",
            "severity": "Unknown",
            "status": "checked",
            "sources": sources,
            "source_timestamps": _source_timestamps(source_urls),
            "malicious": False,
            "details": (
                (
                    "The email address's public domain did not match the available "
                    "OpenPhish phishing feed. This does not assess the mailbox, sender "
                    "identity, or message, and does not prove the address is safe."
                    if kind in {"email", "e-mail"}
                    else
                    "No match in the available public feeds. These feeds cover only "
                    "known phishing URLs and Feodo botnet C2 IPs; no match does not "
                    "prove this indicator is safe."
                )
            ),
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    if stale_sources:
        return {
            "type": indicator["type"],
            "value": indicator["value"],
            "verdict": "Check unavailable",
            "severity": "Unknown",
            "status": "stale",
            "sources": sources,
            "source_timestamps": _source_timestamps(source_urls),
            "details": (
                "The Feodo Tracker data is older than "
                f"{FEODO_MAX_AGE_DAYS} days, so it was not used to make a current verdict."
            ),
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    return {
        "type": indicator["type"],
        "value": indicator["value"],
        "verdict": "Check unavailable",
        "severity": "Unknown",
        "status": "unavailable",
        "sources": [],
        "details": "No configured threat-intelligence source returned a result.",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "sources_attempted": attempted,
    }


def _is_ip_entry(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _is_http_url(value: str) -> bool:
    parsed = urlsplit(value)
    return parsed.scheme.casefold() in {"http", "https"} and bool(parsed.hostname)


def analyze_indicators(indicators: list[dict]) -> dict:
    results = []
    for indicator in indicators:
        feed_result = _feed_result(indicator)
        kind = indicator.get("type", "").strip().casefold()
        email_validation = None
        if kind in {"email", "e-mail"}:
            email_validation = validate_email(indicator.get("value", ""))
            feed_result["email_validation"] = email_validation

        vt_result = lookup_indicator(indicator) if is_configured() else None
        if vt_result:
            feed_result["virustotal"] = vt_result
            if vt_result["verdict"] == "Malicious":
                feed_result.update({
                    "verdict": "Malicious",
                    "severity": "High",
                    "status": "listed",
                    "details": vt_result["details"],
                })
            elif vt_result["verdict"] == "Suspicious" and feed_result["verdict"] != "Malicious":
                feed_result.update({
                    "verdict": "Suspicious",
                    "severity": "Medium",
                    "status": "reported",
                    "details": vt_result["details"],
                })
            elif vt_result["verdict"] == "No detections" and feed_result["verdict"] != "Malicious":
                feed_result.update({
                    "verdict": "No detections",
                    "severity": "Low",
                    "status": "reported",
                    "details": vt_result["details"],
                })
            elif vt_result["status"] in {
                "reported", "no_analysis", "not_found"
            } and feed_result["status"] in {"unavailable", "not_eligible", "stale"}:
                feed_result.update({
                    "verdict": vt_result["verdict"],
                    "severity": vt_result["severity"],
                    "status": vt_result["status"],
                    "details": vt_result["details"],
                })

        # If it's an email and email validation found it invalid or undeliverable or disposable
        if email_validation:
            if email_validation["deliverable"] in {"Undeliverable", "Invalid"}:
                feed_result.update({
                    "verdict": email_validation["verdict"],
                    "severity": email_validation["severity"],
                    "details": email_validation["details"],
                })
            elif email_validation["is_disposable"] and feed_result["verdict"] not in {"Malicious"}:
                feed_result.update({
                    "verdict": "Suspicious (Disposable Email)",
                    "severity": "Medium",
                    "details": email_validation["details"],
                })
            elif feed_result["verdict"] in {"No detections", "No known threat match"}:
                feed_result["details"] = f"{email_validation['details']} {feed_result['details']}".strip()

        # If it's a domain or URL, perform DNS host resolution check
        if kind in {"domain", "hostname", "url", "uri"}:
            raw_val = indicator.get("value", "")
            if "://" not in raw_val:
                test_url = f"https://{raw_val}"
            else:
                test_url = raw_val
            target_host = urlsplit(test_url).hostname or raw_val
            dns_res = check_host_resolution(target_host)
            feed_result["dns_resolution"] = dns_res
            if not dns_res["exists"]:
                if feed_result["verdict"] not in {"Malicious", "Private Network (Not Malicious)"}:
                    feed_result.update({
                        "verdict": "Unregistered / Inactive Domain (NXDOMAIN)",
                        "severity": "Medium",
                        "status": "nxdomain",
                        "details": dns_res["details"],
                    })
            else:
                feed_result["details"] = f"[{dns_res['details']}] {feed_result['details']}".strip()
        results.append(feed_result)

    if any(item["verdict"] == "Malicious" for item in results):
        verdict, severity = "Malicious", "High"
    elif any(item["verdict"] == "Suspicious" for item in results):
        verdict, severity = "Suspicious", "Medium"
    elif results and all(item["verdict"] == "No detections" for item in results):
        verdict, severity = "No detections", "Low"
    elif results and all(item["verdict"] == "Private Network (Not Malicious)" for item in results):
        verdict, severity = "Private Network (Not Malicious)", "Low"
    elif results and all(item["status"] == "checked" for item in results):
        verdict, severity = "No known threat match", "Unknown"
    elif results and any(item["status"] in {"checked", "reported", "listed"} for item in results):
        verdict, severity = "Inconclusive", "Unknown"
    else:
        verdict, severity = "Check unavailable", "Unknown"

    return {
        "provider": "OpenPhish and abuse.ch Feodo Tracker",
        "verdict": verdict,
        "severity": severity,
        "indicators": results,
        "checked_indicators": sum(
            item["status"] in {"checked", "reported", "listed"}
            for item in results
        ),
        "total_indicators": len(results),
    }
