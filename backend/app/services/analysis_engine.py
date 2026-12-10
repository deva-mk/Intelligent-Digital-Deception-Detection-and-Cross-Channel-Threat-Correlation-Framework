import ipaddress
import math
import re
from urllib.parse import urlparse

from app.ml.text_model import predict_proba as ml_predict

URL_RE = re.compile(r"https?://[^\s\"']+|(?:www\.)?[A-Za-z0-9-]+\.[A-Za-z]{2,}[^\s\"']*", re.I)
PHONE_RE = re.compile(r"(?:\+?\d{1,3}[\s-]?)?(?:\d[\s-]?){7,13}")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

BRANDS = {
    "google": ["google.com"],
    "microsoft": ["microsoft.com", "office.com", "live.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "paypal": ["paypal.com"],
    "netflix": ["netflix.com"],
    "sbi": ["onlinesbi.sbi", "sbi.co.in"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
}

URGENCY = ["urgent", "immediately", "suspension", "suspended", "verify", "expired",
           "act now", "today", "within 24 hours", "blocked",
           "உடனே", "சமர்ப்பிக்க", "சரிபார்க்க"]
SECRETS = ["otp", "password", "credential", "pin", "cvv", "cvv number",
           "கடவுச்சொல்", "ஓடிபி"]
PAYMENT = ["payment", "refund", "reward", "cashback", "fee", "lottery", "winner",
           "கட்டணம்", "பணம் அனுப்ப"]
THREAT = ["account will be", "permanently locked", "legal action", "blocked",
          "suspended", "close your account"]


def extract_indicators(text):
    urls = URL_RE.findall(text)
    domains = []
    for raw in urls:
        candidate = raw if "://" in raw else "//" + raw
        try:
            host = urlparse(candidate).hostname
            if host:
                domains.append(host.lower())
        except ValueError:
            pass
    return {
        "urls": list(dict.fromkeys(urls)),
        "domains": list(dict.fromkeys(domains)),
        "phones": [p.strip() for p in dict.fromkeys(PHONE_RE.findall(text)) if len(p.strip()) >= 8],
        "emails": list(dict.fromkeys(EMAIL_RE.findall(text))),
    }


def _fuzzy_brand_domain(domain, brand):
    """Typosquatting-style similarity between a domain label and a brand."""
    from difflib import SequenceMatcher
    label = domain.split(".")[0]
    ratio = SequenceMatcher(None, label, brand).ratio()
    return ratio


def analyze_url(url, feed_results=None):
    """Lexical URL analysis. feed_results: list of feed lookups already done."""
    raw = url.strip()
    candidate = raw if "://" in raw else "//" + raw
    try:
        parsed = urlparse(candidate)
        host = parsed.hostname or ""
    except ValueError:
        return {"module": "url", "category": "Insufficient evidence", "confidence": 0.0,
                "reasons": ["The URL could not be parsed."], "features": {}, "evidence": []}
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    features = {
        "length": len(raw),
        "domain_length": len(host),
        "subdomain_count": max(host.count(".") - 1, 0),
        "ip_address": is_ip,
        "https": parsed.scheme.lower() == "https",
        "suspicious_symbols": sum(raw.count(c) for c in ["@", "-", "_"]),
        "shortener": host.lower() in {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
                                      "is.gd", "cutt.ly", "rb.gy", "tiny.cc"},
        "suspicious_keywords": any(k in raw.lower() for k in
                                   ["login", "verify", "secure", "account", "update",
                                    "urgent", "confirm", "kyc", "otp"]),
    }
    evidence = [
        f"Hostname: {host or '(none)'}",
        f"HTTPS {'present' if features['https'] else 'absent'}",
        f"IP-as-hostname: {'yes' if is_ip else 'no'}",
        f"Subdomains: {features['subdomain_count']}, URL length: {features['length']}",
    ]
    reasons, score = [], 0
    if is_ip:
        score += 3; reasons.append("The hostname is a bare IP address.")
    if not features["https"]:
        score += 1; reasons.append("HTTPS is not present.")
    if features["shortener"]:
        score += 2; reasons.append("The URL uses a known URL shortener.")
    if features["suspicious_keywords"]:
        score += 2; reasons.append("Contains account-security or urgency keywords.")
    if features["subdomain_count"] >= 3:
        score += 1; reasons.append("Unusually deep subdomain structure.")
    if features["length"] > 100:
        score += 1; reasons.append("Unusually long URL.")
    if "@" in raw:
        score += 2; reasons.append("Contains an @ symbol before the host (classic obfuscation).")

    category, confidence = "Insufficient evidence", 0.20
    if score >= 5:
        category, confidence = "Suspicious", min(0.75, 0.40 + score * 0.055)
    elif score > 0:
        category, confidence = "Suspicious", min(0.55, 0.30 + score * 0.05)
    else:
        reasons = ["No strong lexical URL indicators were found; this is not proof of legitimacy."]

    # Threat feed results can override with verifiable evidence
    for feed in (feed_results or []):
        if feed.get("status") == "Known malicious":
            category, confidence = "Known malicious", 0.95
            reasons.append(f"Listed by {feed['source']} threat intelligence feed.")
        elif feed.get("status") == "No match" and category == "Insufficient evidence":
            reasons.append(f"No match in the {feed['source']} feed (feed not proof of legitimacy).")

    return {"module": "url", "category": category, "confidence": round(confidence, 3),
            "reasons": reasons, "features": features, "evidence": evidence}


def analyze_message(text):
    """Rule-based + ML NLP analysis with explicit uncertainty separation."""
    low = text.lower()
    has_tamil = any("\u0b80" <= ch <= "\u0bff" for ch in text)
    matches = lambda terms: [t for t in terms if t.lower() in low]
    urgency, secrets = matches(URGENCY), matches(SECRETS)
    payment, threat = matches(PAYMENT), matches(THREAT)
    indicators = extract_indicators(text)
    language = "tamil-english code-mixed" if has_tamil else "english"
    evidence, reasons = [f"Language detected: {language}"], []
    score = 0
    if urgency:
        score += 2; evidence.append("Urgency language: " + ", ".join(urgency[:4]))
        reasons.append("Uses urgency or forced-action language.")
    if secrets:
        score += 3; evidence.append("Secret/OTP request: " + ", ".join(secrets[:4]))
        reasons.append("Requests credentials, PIN, CVV or OTP.")
    if payment:
        score += 1; evidence.append("Payment/reward manipulation: " + ", ".join(payment[:4]))
    if threat:
        score += 1; evidence.append("Threatening language: " + ", ".join(threat[:3]))
        reasons.append("Contains threatening account-action language.")
    if indicators["urls"]:
        score += 1; evidence.append("Contains URL(s)")
    if indicators["phones"]:
        evidence.append("Phone number entity present")
    if indicators["emails"]:
        evidence.append("Email address entity present")

    # ML baseline (TF-IDF + Logistic Regression). Probability is reported only
    # when the model is configured; otherwise uncertainty is stated explicitly.
    ml = ml_predict(text)
    ml_probability, top_terms = ml["probability"], ml["top_terms"]
    if ml["configured"]:
        evidence.append(f"ML model P(smish) = {ml_probability:.3f} (uncalibrated baseline)")
        if top_terms:
            evidence.append("Model-influencing terms: " + ", ".join(top_terms[:6]))
        if ml_probability >= 0.65:
            score += 2
        elif ml_probability >= 0.45:
            score += 1
    else:
        evidence.append("ML message model not configured; analysis used lexical rules only.")

    if score >= 5:
        category, confidence = "Suspicious", min(0.80, 0.45 + score * 0.055)
    elif score > 0:
        category, confidence = "Suspicious", min(0.60, 0.32 + score * 0.055)
    else:
        category, confidence = "Likely legitimate", 0.35
        reasons = ["No strong social-engineering indicators were found."]
    if not ml["configured"] and ml.get("error"):
        reasons.append(f"ML baseline unavailable: {ml['error']}")
    return {"module": "message", "category": category, "confidence": round(confidence, 3),
            "reasons": reasons, "evidence": evidence, "entities": indicators,
            "language": language, "ml": {"configured": ml["configured"],
                                         "probability": ml_probability,
                                         "top_terms": top_terms}}


def analyze_brand(text, brand_references=None):
    low = text.lower()
    if brand_references is None:
        references = [{"name": name, "official_domains": ",".join(domains)}
                      for name, domains in BRANDS.items()]
    else:
        references = brand_references
    matches = []
    for reference in references:
        name = str(reference.get("name", "")).strip().lower()
        domains = [d.strip().lower() for d in
                   str(reference.get("official_domains", "")).split(",") if d.strip()]
        if name and name in low:
            matches.append((name, domains))
    if not matches:
        return {"module": "brand", "category": "Insufficient evidence", "confidence": 0.20,
                "reasons": ["No trusted-brand reference was identified."], "evidence": []}
    indicator_domains = extract_indicators(text)["domains"]
    evidence, reasons = [], []
    from difflib import SequenceMatcher
    for brand, official in matches:
        evidence.append(f"Brand reference: {brand} (official: {', '.join(official)})")
        for domain in indicator_domains:
            if any(domain == d or domain.endswith("." + d) for d in official):
                evidence.append(f"{domain} matches an official {brand} domain")
                continue
            ratio = _fuzzy_brand_domain(domain, brand)
            if ratio >= 0.6:
                evidence.append(f"Typosquatting signal: '{domain}' is {ratio:.0%} similar "
                                f"to '{brand}' but not an official domain")
            else:
                evidence.append(f"Domain mismatch: {domain} is not an official {brand} domain")
            reasons.append(f"{brand} was claimed, but the domain {domain} does not belong "
                           f"to the trusted domain list.")
    suspicious = bool(reasons)
    return {"module": "brand", "category": "Suspicious" if suspicious else "Insufficient evidence",
            "confidence": 0.70 if suspicious else 0.30,
            "reasons": reasons or ["Brand reference matched, but no sufficient domain mismatch was found."],
            "evidence": evidence, "brands": [b for b, _ in matches], "domains": indicator_domains}


# ---------- Evidence-aware risk engine ----------

def assess_risk(module_results, feed_matches, campaign_confidence):
    """Combine module outputs into an overall risk verdict with uncertainty.

    Model confidence, evidence strength and severity are kept separate:
    - category: evidence-aware verdict
    - confidence: aggregated module confidence
    - uncertainty: explicit statement of what is not known
    """
    weights = {"Known malicious": 3, "Suspicious": 2,
               "Insufficient evidence": 0, "Likely legitimate": -1}
    total = sum(weights.get(r["category"], 0) for r in module_results)
    if any(f.get("status") == "Known malicious" for f in feed_matches):
        total += 3
    if campaign_confidence and campaign_confidence >= 0.7:
        total += 1

    confidence = sum(r["confidence"] for r in module_results) / max(len(module_results), 1)
    if campaign_confidence:
        confidence = (confidence + campaign_confidence) / 2

    if any(f.get("status") == "Known malicious" for f in feed_matches):
        risk, category = "Critical", "Known malicious"
    elif total >= 5:
        risk, category = "High", "Suspicious"
    elif total >= 3:
        risk, category = "Medium", "Suspicious"
    elif total >= 1:
        risk, category = "Low", "Suspicious"
    else:
        risk, category = "Low", "Insufficient evidence"

    uncertainty_parts = []
    if not any(r.get("ml", {}).get("configured") for r in module_results
               if isinstance(r.get("ml"), dict)):
        uncertainty_parts.append("the message ML baseline is not configured")
    if not feed_matches or all(f.get("status") == "Unavailable" for f in feed_matches):
        uncertainty_parts.append("no threat-feed verification was available")
    if campaign_confidence and campaign_confidence < 0.5:
        uncertainty_parts.append("campaign correlation confidence is low")
    uncertainty = ("Confidence in this verdict is limited because "
                   + " and ".join(uncertainty_parts) + ".") if uncertainty_parts else \
        "All available evidence channels contributed to this verdict."

    reasons = []
    for r in module_results:
        reasons.extend(r.get("reasons", []))
    if campaign_confidence:
        reasons.append(f"Campaign correlation confidence: {campaign_confidence:.2f}")
    for f in feed_matches:
        if f.get("status") in ("Known malicious", "No match"):
            reasons.append(f"{f['source']}: {f['status']}")

    return {"risk_category": risk, "result_category": category,
            "confidence": round(confidence, 3), "uncertainty": uncertainty,
            "reasons": reasons}


RECOMMENDATIONS = {
    "Known malicious": [
        "Do not open or share the submitted indicator.",
        "Report it to the relevant threat-intelligence feed and your security team.",
        "If credentials were already entered, change them immediately and enable MFA.",
        "Block the indicator at your mail gateway or firewall if you manage one.",
    ],
    "Suspicious": [
        "Do not click or open the submitted link.",
        "Never share OTPs, passwords or payment credentials.",
        "Verify the organization through a known official channel.",
        "Report the message to the relevant service provider (e.g. 1905 in India).",
    ],
    "Insufficient evidence": [
        "Treat the content with caution until verified.",
        "Do not enter credentials on any linked page.",
        "Verify the sender through an independent official channel.",
    ],
    "Likely legitimate": [
        "No urgent action is required based on available evidence.",
        "Remain cautious if the message asks for personal information later.",
    ],
}
