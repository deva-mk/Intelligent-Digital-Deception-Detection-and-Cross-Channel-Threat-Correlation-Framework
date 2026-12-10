import os
import httpx

SHORT_TIMEOUT = 5.0


def lookup_urlhaus(url: str):
    """Synchronous URLhaus lookup. Never fabricates matches: when the connector
    is not configured or unreachable the status is clearly reported."""
    endpoint = os.getenv("URLHAUS_API_URL", "https://urlhaus-api.abuse.ch/v1")
    try:
        with httpx.Client(timeout=SHORT_TIMEOUT) as client:
            response = client.post(f"{endpoint}/url/", data={"url": url})
            if response.status_code != 200:
                return {"source": "URLhaus", "status": "Unavailable",
                        "details": f"Feed returned HTTP {response.status_code}."}
            data = response.json()
            if data.get("query_status") == "ok" and data.get("url_status"):
                return {"source": "URLhaus", "status": "Known malicious",
                        "details": f"Listed by URLhaus ({data.get('url_status')}); "
                                   f"reference: {data.get('urlhaus_reference', '')}"}
            return {"source": "URLhaus", "status": "No match", "details": "Not reported in URLhaus dataset."}
    except (httpx.HTTPError, ValueError) as exc:
        return {"source": "URLhaus", "status": "Unavailable",
                "details": f"Feed could not be reached: {type(exc).__name__}"}


def lookup_phishtank(url: str):
    key = os.getenv("PHISHTANK_API_KEY")
    if not key:
        return {"source": "PhishTank", "status": "Unavailable",
                "details": "PHISHTANK_API_KEY is not configured."}
    endpoint = os.getenv("PHISHTANK_API_URL", "https://checkurl.phishtank.com/checkurl/")
    try:
        with httpx.Client(timeout=SHORT_TIMEOUT) as client:
            response = client.post(endpoint, data={"url": url, "format": "json", "app_key": key})
            if response.status_code != 200:
                return {"source": "PhishTank", "status": "Unavailable",
                        "details": f"Feed returned HTTP {response.status_code}."}
            data = response.json()
            result = data.get("results", {})
            if result.get("in_database"):
                verified = result.get("verified", False)
                return {"source": "PhishTank", "status": "Known malicious",
                        "details": f"Listed in PhishTank (verified={verified}); "
                                   f"phish_id={result.get('phish_id', '')}"}
            return {"source": "PhishTank", "status": "No match", "details": "Not found in PhishTank."}
    except (httpx.HTTPError, ValueError) as exc:
        return {"source": "PhishTank", "status": "Unavailable",
                "details": f"Feed could not be reached: {type(exc).__name__}"}


def lookup_indicator(url: str):
    """Run every configured connector against an indicator."""
    results = [lookup_urlhaus(url)]
    if os.getenv("PHISHTANK_API_KEY"):
        results.append(lookup_phishtank(url))
    for result in results:
        result["indicator"] = url
    return results
