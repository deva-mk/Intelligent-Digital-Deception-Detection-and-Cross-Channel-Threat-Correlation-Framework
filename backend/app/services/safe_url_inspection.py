import ipaddress
import os
import re
from urllib.parse import urlsplit


DISABLED_REASON = (
    "Live inspection is disabled until network-level isolation, DNS rebinding "
    "protection, redirect validation, and an explicit domain allowlist are verified."
)


def validate_inspection_target(value):
    """Apply static safeguards; this function never resolves or connects to a host."""
    try:
        parsed = urlsplit(value)
        hostname = (parsed.hostname or "").rstrip(".").lower()
        port = parsed.port
    except ValueError:
        return False, "Malformed URL."
    if (parsed.scheme.lower() != "https" or not hostname
            or parsed.username is not None or parsed.password is not None
            or "@" in parsed.netloc):
        return False, "Only credential-free HTTPS URLs are accepted."
    if port not in (None, 443):
        return False, "Only the default HTTPS port is permitted."
    try:
        address = ipaddress.ip_address(hostname)
        if not address.is_global:
            return False, "Non-public IP destinations are forbidden."
        return False, "IP-literal destinations are not on the permitted domain list."
    except ValueError:
        pass
    if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+|[0-9.]+)", hostname):
        return False, "Numeric IP-like hostnames are forbidden."
    if hostname == "localhost" or hostname.endswith((".localhost", ".local", ".internal")):
        return False, "Local and internal hostnames are forbidden."
    allowlist = {
        item.strip().lower().rstrip(".")
        for item in os.getenv("URL_INSPECTION_ALLOWLIST", "").split(",")
        if item.strip()
    }
    denylist = {
        item.strip().lower().rstrip(".")
        for item in os.getenv("URL_INSPECTION_DENYLIST", "").split(",")
        if item.strip()
    }
    if not allowlist:
        return False, "No explicit inspection domain allowlist is configured."
    if any(hostname == domain or hostname.endswith("." + domain) for domain in denylist):
        return False, "The destination matches the configured denylist."
    if not any(hostname == domain or hostname.endswith("." + domain) for domain in allowlist):
        return False, "The destination is outside the configured allowlist."
    return True, "Static policy checks passed; live inspection remains disabled."
