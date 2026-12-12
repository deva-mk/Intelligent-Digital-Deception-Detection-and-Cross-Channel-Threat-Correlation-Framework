"""External threat-intelligence connectors (URLhaus and PhishTank).

Features:
- Configurable endpoints, timeouts, and optional API keys via environment variables
- Schema validation of external JSON payloads
- HTTP 429 rate-limit awareness and backoff metadata
- Thread-safe TTL caching to prevent redundant external lookups
- Explicit error attribution; never fabricates threat matches
"""
from datetime import datetime, timezone
import os
import threading
import time
import httpx

SHORT_TIMEOUT = float(os.getenv("THREAT_FEED_TIMEOUT", "5.0"))
CACHE_TTL_SECONDS = int(os.getenv("THREAT_FEED_CACHE_TTL", "900"))

_cache_lock = threading.Lock()
_cache: dict[tuple[str, str], tuple[float, dict]] = {}
_feed_telemetry: dict[str, dict] = {
    "URLhaus": {"last_checked": None, "last_status": "Not yet queried", "last_error": None, "rate_limited_until": 0.0},
    "PhishTank": {"last_checked": None, "last_status": "Not yet queried", "last_error": None, "rate_limited_until": 0.0},
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _get_cached(source: str, indicator: str):
    now = time.monotonic()
    with _cache_lock:
        entry = _cache.get((source, indicator))
        if entry and (now - entry[0]) < CACHE_TTL_SECONDS:
            result = dict(entry[1])
            result["cached"] = True
            return result
    return None


def _set_cached(source: str, indicator: str, result: dict):
    # Cache definitive results and short-lived unavailability so we don't hammer failing feeds
    ttl_override = None
    if result.get("status") in ("Unavailable", "Rate limited"):
        ttl_override = time.monotonic() - max(CACHE_TTL_SECONDS - 60, 0)
    with _cache_lock:
        _cache[(source, indicator)] = (ttl_override or time.monotonic(), dict(result))


def _record_telemetry(source: str, status: str, error: str | None = None, retry_after: int = 0):
    with _cache_lock:
        state = _feed_telemetry.setdefault(source, {})
        state["last_checked"] = _utc_now_iso()
        state["last_status"] = status
        state["last_error"] = error
        if retry_after > 0:
            state["rate_limited_until"] = time.monotonic() + retry_after


def get_feed_telemetry() -> list[dict]:
    with _cache_lock:
        cache_size = len(_cache)
        urlhaus_url = os.getenv("URLHAUS_API_URL", "https://urlhaus-api.abuse.ch/v1").strip()
        phishtank_key = bool(os.getenv("PHISHTANK_API_KEY", "").strip())
        return [
            {
                "name": "URLhaus",
                "configured": bool(urlhaus_url),
                "requires_key": False,
                "auth_key_set": bool(os.getenv("URLHAUS_AUTH_KEY", "").strip()),
                "last_checked": _feed_telemetry["URLhaus"]["last_checked"],
                "last_status": _feed_telemetry["URLhaus"]["last_status"],
                "last_error": _feed_telemetry["URLhaus"]["last_error"],
                "cache_entries": cache_size,
            },
            {
                "name": "PhishTank",
                "configured": phishtank_key,
                "requires_key": True,
                "auth_key_set": phishtank_key,
                "last_checked": _feed_telemetry["PhishTank"]["last_checked"],
                "last_status": _feed_telemetry["PhishTank"]["last_status"]
                if phishtank_key else "Needs PHISHTANK_API_KEY",
                "last_error": _feed_telemetry["PhishTank"]["last_error"],
                "cache_entries": cache_size,
            },
        ]


def clear_cache():
    with _cache_lock:
        _cache.clear()
        for src in _feed_telemetry:
            _feed_telemetry[src]["rate_limited_until"] = 0.0


def lookup_urlhaus(url: str) -> dict:
    """Synchronous URLhaus lookup with validation, timeout, rate-limit, and TTL caching."""
    endpoint = os.getenv("URLHAUS_API_URL", "https://urlhaus-api.abuse.ch/v1").strip().rstrip("/")
    checked_at = _utc_now_iso()
    if not endpoint:
        res = {
            "source": "URLhaus",
            "status": "Unavailable",
            "details": "URLHAUS_API_URL is disabled or empty.",
            "last_updated": checked_at,
            "cached": False,
        }
        _record_telemetry("URLhaus", "Disabled", res["details"])
        return res

    cached = _get_cached("URLhaus", url)
    if cached:
        return cached

    with _cache_lock:
        limited_until = _feed_telemetry["URLhaus"].get("rate_limited_until", 0.0)
    if time.monotonic() < limited_until:
        return {
            "source": "URLhaus",
            "status": "Rate limited",
            "details": "URLhaus lookup temporarily paused due to HTTP 429 rate limiting.",
            "last_updated": checked_at,
            "cached": False,
        }

    headers = {}
    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if auth_key:
        headers["Auth-Key"] = auth_key

    try:
        with httpx.Client(timeout=SHORT_TIMEOUT) as client:
            response = client.post(f"{endpoint}/url/", data={"url": url}, headers=headers)
        if response.status_code == 429:
            retry_after = int(response.headers.get("Retry-After", "60") or 60)
            res = {
                "source": "URLhaus",
                "status": "Rate limited",
                "details": f"URLhaus rate limit exceeded (HTTP 429; retry after {retry_after}s).",
                "last_updated": checked_at,
                "cached": False,
            }
            _record_telemetry("URLhaus", "Rate limited", res["details"], retry_after=min(retry_after, 300))
            return res
        if response.status_code in (401, 403):
            res = {
                "source": "URLhaus",
                "status": "Unavailable",
                "details": "URLhaus Auth-Key required (configure URLHAUS_AUTH_KEY in backend/.env).",
                "last_updated": checked_at,
                "cached": False,
            }
            _record_telemetry("URLhaus", "Needs URLHAUS_AUTH_KEY", res["details"])
            _set_cached("URLhaus", url, res)
            return res
        if response.status_code != 200:
            res = {
                "source": "URLhaus",
                "status": "Unavailable",
                "details": f"Feed returned HTTP {response.status_code}.",
                "last_updated": checked_at,
                "cached": False,
            }
            _record_telemetry("URLhaus", "Error", res["details"])
            _set_cached("URLhaus", url, res)
            return res

        data = response.json()
        if not isinstance(data, dict) or "query_status" not in data:
            res = {
                "source": "URLhaus",
                "status": "Unavailable",
                "details": "Feed returned an unexpected response schema.",
                "last_updated": checked_at,
                "cached": False,
            }
            _record_telemetry("URLhaus", "Invalid schema", res["details"])
            return res

        if data.get("query_status") == "ok" and data.get("url_status"):
            res = {
                "source": "URLhaus",
                "status": "Known malicious",
                "details": (
                    f"Listed by URLhaus ({data.get('url_status')}); "
                    f"threat: {data.get('threat', 'malware')}; "
                    f"reference: {data.get('urlhaus_reference', '')}"
                ),
                "last_updated": checked_at,
                "cached": False,
            }
            _record_telemetry("URLhaus", "Operational (match)")
            _set_cached("URLhaus", url, res)
            return res

        res = {
            "source": "URLhaus",
            "status": "No match",
            "details": "Not reported in URLhaus dataset.",
            "last_updated": checked_at,
            "cached": False,
        }
        _record_telemetry("URLhaus", "Operational")
        _set_cached("URLhaus", url, res)
        return res
    except httpx.TimeoutException:
        res = {
            "source": "URLhaus",
            "status": "Unavailable",
            "details": f"Feed request timed out after {SHORT_TIMEOUT:.1f}s.",
            "last_updated": checked_at,
            "cached": False,
        }
        _record_telemetry("URLhaus", "Timeout", res["details"])
        return res
    except (httpx.HTTPError, ValueError) as exc:
        res = {
            "source": "URLhaus",
            "status": "Unavailable",
            "details": f"Feed could not be reached: {type(exc).__name__}",
            "last_updated": checked_at,
            "cached": False,
        }
        _record_telemetry("URLhaus", "Unavailable", res["details"])
        return res


def lookup_phishtank(url: str) -> dict:
    """Synchronous PhishTank lookup with validation, timeout, rate-limit, and TTL caching."""
    checked_at = _utc_now_iso()
    key = os.getenv("PHISHTANK_API_KEY", "").strip()
    if not key:
        res = {
            "source": "PhishTank",
            "status": "Unavailable",
            "details": "PHISHTANK_API_KEY is not configured.",
            "last_updated": checked_at,
            "cached": False,
        }
        _record_telemetry("PhishTank", "Needs PHISHTANK_API_KEY", res["details"])
        return res

    cached = _get_cached("PhishTank", url)
    if cached:
        return cached

    endpoint = os.getenv("PHISHTANK_API_URL", "https://checkurl.phishtank.com/checkurl/").strip()
    try:
        with httpx.Client(timeout=SHORT_TIMEOUT) as client:
            response = client.post(
                endpoint,
                data={"url": url, "format": "json", "app_key": key},
                headers={"User-Agent": "phishtank/scamnex"},
            )
        if response.status_code == 429:
            retry_after = int(response.headers.get("Retry-After", "60") or 60)
            res = {
                "source": "PhishTank",
                "status": "Rate limited",
                "details": f"PhishTank rate limit exceeded (HTTP 429; retry after {retry_after}s).",
                "last_updated": checked_at,
                "cached": False,
            }
            _record_telemetry("PhishTank", "Rate limited", res["details"], retry_after=min(retry_after, 300))
            return res
        if response.status_code in (401, 403):
            res = {
                "source": "PhishTank",
                "status": "Unavailable",
                "details": "PhishTank rejected PHISHTANK_API_KEY (HTTP 401/403).",
                "last_updated": checked_at,
                "cached": False,
            }
            _record_telemetry("PhishTank", "Auth rejected", res["details"])
            return res
        if response.status_code != 200:
            res = {
                "source": "PhishTank",
                "status": "Unavailable",
                "details": f"Feed returned HTTP {response.status_code}.",
                "last_updated": checked_at,
                "cached": False,
            }
            _record_telemetry("PhishTank", "Error", res["details"])
            return res

        data = response.json()
        if not isinstance(data, dict) or not isinstance(data.get("results"), dict):
            res = {
                "source": "PhishTank",
                "status": "Unavailable",
                "details": "Feed returned an unexpected response schema.",
                "last_updated": checked_at,
                "cached": False,
            }
            _record_telemetry("PhishTank", "Invalid schema", res["details"])
            return res

        result = data["results"]
        if result.get("in_database"):
            verified = result.get("verified", False)
            res = {
                "source": "PhishTank",
                "status": "Known malicious",
                "details": f"Listed in PhishTank (verified={verified}); phish_id={result.get('phish_id', '')}",
                "last_updated": checked_at,
                "cached": False,
            }
            _record_telemetry("PhishTank", "Operational (match)")
            _set_cached("PhishTank", url, res)
            return res

        res = {
            "source": "PhishTank",
            "status": "No match",
            "details": "Not found in PhishTank.",
            "last_updated": checked_at,
            "cached": False,
        }
        _record_telemetry("PhishTank", "Operational")
        _set_cached("PhishTank", url, res)
        return res
    except httpx.TimeoutException:
        res = {
            "source": "PhishTank",
            "status": "Unavailable",
            "details": f"Feed request timed out after {SHORT_TIMEOUT:.1f}s.",
            "last_updated": checked_at,
            "cached": False,
        }
        _record_telemetry("PhishTank", "Timeout", res["details"])
        return res
    except (httpx.HTTPError, ValueError) as exc:
        res = {
            "source": "PhishTank",
            "status": "Unavailable",
            "details": f"Feed could not be reached: {type(exc).__name__}",
            "last_updated": checked_at,
            "cached": False,
        }
        _record_telemetry("PhishTank", "Unavailable", res["details"])
        return res


def lookup_indicator(url: str) -> list[dict]:
    """Run configured threat-intelligence connectors against a URL indicator."""
    results = []
    if os.getenv("URLHAUS_API_URL", "https://urlhaus-api.abuse.ch/v1").strip():
        results.append(lookup_urlhaus(url))
    if os.getenv("PHISHTANK_API_KEY", "").strip():
        results.append(lookup_phishtank(url))
    for result in results:
        result["indicator"] = url
    return results
