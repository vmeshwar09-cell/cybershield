import re
import socket
import subprocess

DISPOSABLE_DOMAINS = {
    "10minutemail.com", "10minutemail.net", "tempmail.com", "temp-mail.org",
    "guerrillamail.com", "guerrillamail.net", "guerrillamail.org", "sharklasers.com",
    "mailinator.com", "yopmail.com", "yopmail.fr", "throwawaymail.com",
    "dispostable.com", "trashmail.com", "trashmail.net", "fakeinbox.com",
    "getairmail.com", "mohmal.com", "nada.ltd", "burnermail.io", "maildrop.cc",
    "mytemp.email", "generator.email", "crazymailing.com", "emailondeck.com",
    "tempail.com", "minuteinbox.com", "inboxkitten.com", "dropmail.me"
}

POPULAR_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com",
    "aol.com", "protonmail.com", "proton.me", "zoho.com", "gmx.com"
}


def check_host_resolution(host: str) -> dict:
    clean_host = host.strip().rstrip(".").casefold()
    try:
        addresses = socket.gethostbyname_ex(clean_host)[2]
        return {
            "exists": True,
            "host": clean_host,
            "ips": addresses[:4],
            "details": f"Domain resolved successfully to IP(s): {', '.join(addresses[:3])}."
        }
    except Exception:
        return {
            "exists": False,
            "host": clean_host,
            "ips": [],
            "details": f"Domain '{clean_host}' could not be resolved by DNS (NXDOMAIN or host down). It appears to be non-existent or inactive."
        }


def _check_mx_records(domain: str) -> tuple[bool, list[str]]:
    mx_hosts = []
    try:
        proc = subprocess.run(
            ["nslookup", "-type=mx", domain],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if "mail exchanger =" in line:
                    parts = line.split("mail exchanger =")
                    if len(parts) > 1:
                        host = parts[1].strip().rstrip(".")
                        if host:
                            mx_hosts.append(host)
    except Exception:
        pass

    if not mx_hosts:
        try:
            addr = socket.gethostbyname(domain)
            if addr:
                return True, [f"A-record fallback ({addr})"]
        except Exception:
            return False, []
        return False, []

    return True, mx_hosts


def validate_email(email_address: str) -> dict:
    raw = email_address.strip()
    match = re.fullmatch(r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)$", raw)
    if not match:
        return {
            "valid_format": False,
            "deliverable": "Invalid",
            "is_disposable": False,
            "has_mx": False,
            "mx_records": [],
            "domain": "",
            "mailbox": "",
            "details": "The email syntax is malformed or missing a valid domain format.",
            "verdict": "Invalid",
            "severity": "High"
        }

    mailbox, _, domain = raw.rpartition("@")
    domain = domain.casefold().rstrip(".")

    is_disposable = domain in DISPOSABLE_DOMAINS or any(domain.endswith(f".{d}") for d in DISPOSABLE_DOMAINS)
    has_mx, mx_hosts = _check_mx_records(domain)

    if not has_mx:
        return {
            "valid_format": True,
            "deliverable": "Undeliverable",
            "is_disposable": is_disposable,
            "has_mx": False,
            "mx_records": [],
            "domain": domain,
            "mailbox": mailbox,
            "details": f"Domain '{domain}' does not have any active mail exchanger (MX) or DNS records to receive mail.",
            "verdict": "Undeliverable",
            "severity": "High"
        }

    if is_disposable:
        return {
            "valid_format": True,
            "deliverable": "Disposable",
            "is_disposable": True,
            "has_mx": True,
            "mx_records": mx_hosts[:3],
            "domain": domain,
            "mailbox": mailbox,
            "details": f"'{domain}' is identified as a temporary/disposable burner email service commonly used for spam or fraud.",
            "verdict": "Suspicious",
            "severity": "Medium"
        }

    notice = f"Domain '{domain}' has valid MX mail servers."
    if domain in POPULAR_EMAIL_PROVIDERS:
        notice += " Individual mailbox existence cannot be confirmed without sending a message because provider policies block recipient probing."

    return {
        "valid_format": True,
        "deliverable": "Deliverable domain",
        "is_disposable": False,
        "has_mx": True,
        "mx_records": mx_hosts[:3],
        "domain": domain,
        "mailbox": mailbox,
        "details": notice,
        "verdict": "Valid",
        "severity": "Low"
    }
