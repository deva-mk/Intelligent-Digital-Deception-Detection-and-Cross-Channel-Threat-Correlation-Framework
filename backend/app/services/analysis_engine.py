"""Core SCAMNEX detection modules and explainable risk-scoring engine.

Provides:
- Indicator extraction (URLs, domains, IP addresses, phones, emails)
- URL intelligence (normalization, lexical/IDN/entropy analysis + URL ML model + feeds)
- Phishing message & Tamil-English code-mixed / transliterated detection
- Brand impersonation, subdomain spoofing, homoglyph & typosquatting detection
- Explainable risk scoring separating risk score, threat probability, and model confidence
"""
from difflib import SequenceMatcher
import ipaddress
import math
import re
from urllib.parse import unquote, urlparse, urlsplit

from app.ml.text_model import predict_proba as ml_predict_text
from app.ml.url_model import predict_proba as ml_predict_url

URL_RE = re.compile(r"https?://[^\s\"'<>]+|(?:www\.)?[A-Za-z0-9-]+\.[A-Za-z]{2,}[^\s\"'<>]*", re.I)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
PHONE_RE = re.compile(r"(?:\+?\d{1,3}[\s-]?)?(?:\d[\s-]?){8,13}")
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
    "axis bank": ["axisbank.com"],
    "airtel": ["airtel.in"],
    "flipkart": ["flipkart.com"],
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "cutt.ly", "rb.gy", "tiny.cc", "shorturl.at", "rebrand.ly",
}

RISKY_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click",
    "loan", "info", "buzz", "work", "icu", "cam", "club", "rest", "cyou",
}

EXECUTABLE_EXTENSIONS = (".exe", ".apk", ".zip", ".scr", ".bat", ".cmd", ".msi", ".js", ".vbs")

URGENCY = [
    "urgent", "immediately", "suspension", "suspended", "verify", "expired",
    "act now", "today", "within 24 hours", "within 12 hours", "within 2 hours",
    "blocked", "deactivated", "reactivate", "expires today",
    "udane", "udanae", "kandippa", "inniku", "seekiram",
    "உடனே", "சமர்ப்பிக்க", "சரிபார்க்க", "அவசரம்",
]

SECRETS = [
    "otp", "password", "credential", "pin", "upi pin", "cvv", "cvv number",
    "pan", "bank details", "card details", "passcode", "mpin",
    "கடவுச்சொல்", "ஓடிபி", "பின் எண்",
]

PAYMENT = [
    "payment", "refund", "reward", "cashback", "fee", "lottery", "winner",
    "customs duty", "redelivery fee", "prize", "credit", "unpaid",
    "panam", "parisu", "kadan", "kattaayam", "செலுத்த",
    "கட்டணம்", "பணம் அனுப்ப", "பணம்", "பரிசு",
]

THREAT = [
    "account will be", "permanently locked", "legal action", "blocked",
    "suspended", "close your account", "unauthorized login", "sim card will be deactivated",
    "aagiduchu", "aagum", "suspend aagidum", "block aagiduchu",
    "முடக்கப்படும்", "நிறுத்தப்படும்", "நடவடிக்கை",
]

IMPERSONATION_CUES = [
    "dear customer", "kyc", "customer care", "helpdesk", "security alert",
    "income tax", "tax refund", "rbi", "cyber crime", "customs", "hr team",
    "it support", "billing", "mailbox", "admin alert", "வாடிக்கையாளர்",
]

TANGLISH_TOKENS = {
    "ungal", "ungga", "unga", "ungaluku", "udane", "udanae", "panam",
    "anuppunga", "anuppu", "pannunga", "pannu", "panniteenga", "pannitanga",
    "seiyavum", "aagiduchu", "aagivittathu", "aagum", "aagidum", "kanakku",
    "parisu", "kadan", "kattaayam", "thodarbu", "ullathu", "irukku",
    "irukka", "illana", "illa", "nalla", "naalaiku", "nandri", "vanakkam",
    "vaanga", "polama", "venum", "kidaikum", "kedachiruku", "mudiyum",
    "sollunga", "paarunga", "inniku", "manikku", "varum", "varuven",
    "poitu", "marakkama", "kandippa", "seekiram", "veetuku",
}

_HOMOGLYPH_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    # Cyrillic homoglyphs
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0445": "x",
    "\u0456": "i",
})


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _normalize_homoglyphs(value: str, one_as: str = "l") -> str:
    mapped = value.lower().translate(_HOMOGLYPH_MAP)
    if one_as != "l":
        mapped = mapped.replace("l", one_as) if "1" in value else mapped
    return mapped.replace("rn", "m").replace("vv", "w")


def normalize_url(url: str) -> dict:
    """Safely normalize and decompose a URL without ever opening or resolving it."""
    raw = (url or "").strip()
    candidate = raw if "://" in raw else f"http://{raw}"
    parsed = urlsplit(candidate)
    scheme = (parsed.scheme or "http").lower()
    raw_host = (parsed.hostname or "").strip().rstrip(".").lower()
    decoded_host = raw_host
    is_punycode = "xn--" in raw_host
    if is_punycode:
        try:
            decoded_host = raw_host.encode("ascii").decode("idna")
        except Exception:
            decoded_host = raw_host
    decoded_path = unquote(parsed.path or "")
    decoded_query = unquote(parsed.query or "")
    try:
        port = parsed.port
    except ValueError:
        port = None
    normalized = f"{scheme}://{raw_host}"
    if port and ((scheme == "https" and port != 443) or (scheme == "http" and port != 80)):
        normalized += f":{port}"
    normalized += decoded_path + (f"?{decoded_query}" if decoded_query else "")
    return {
        "raw": raw,
        "normalized": normalized,
        "scheme": scheme,
        "host": raw_host,
        "decoded_host": decoded_host,
        "is_punycode": is_punycode,
        "port": port,
        "path": decoded_path,
        "query": decoded_query,
        "has_userinfo": parsed.username is not None or parsed.password is not None or "@" in parsed.netloc,
    }


def _is_obfuscated_ip(host: str) -> tuple[bool, bool]:
    """Return (is_standard_ip, is_obfuscated_numeric_ip)."""
    if not host:
        return False, False
    try:
        ipaddress.ip_address(host)
        return True, False
    except ValueError:
        pass
    if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+|(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){3})", host):
        return False, True
    return False, False


def extract_indicators(text: str) -> dict:
    raw_text = str(text or "")
    urls = []
    for match in URL_RE.findall(raw_text):
        cleaned = match.rstrip(".,;:!?)")
        if cleaned and cleaned not in urls:
            urls.append(cleaned)

    domains, ips = [], []
    for raw in urls:
        candidate = raw if "://" in raw else "//" + raw
        try:
            host = (urlparse(candidate).hostname or "").lower().rstrip(".")
            if not host:
                continue
            is_ip, is_obf = _is_obfuscated_ip(host)
            if is_ip:
                if host not in ips:
                    ips.append(host)
            elif not is_obf:
                if host not in domains:
                    domains.append(host)
        except ValueError:
            pass

    for ip in IPV4_RE.findall(raw_text):
        if ip not in ips:
            ips.append(ip)

    phones = []
    for p in PHONE_RE.findall(raw_text):
        stripped = p.strip()
        digits = re.sub(r"\D", "", stripped)
        if 8 <= len(digits) <= 15 and not IPV4_RE.fullmatch(stripped):
            if stripped not in phones:
                phones.append(stripped)

    emails = list(dict.fromkeys(EMAIL_RE.findall(raw_text)))
    return {
        "urls": urls,
        "domains": domains,
        "ips": ips,
        "phones": phones,
        "emails": emails,
    }


def _fuzzy_brand_domain(domain: str, brand: str) -> float:
    label = domain.split(".")[0]
    norm_label = _normalize_homoglyphs(label)
    norm_alt = _normalize_homoglyphs(label, one_as="i")
    brand_clean = re.sub(r"[^a-z0-9]", "", brand.lower())
    return max(
        SequenceMatcher(None, label, brand_clean).ratio(),
        SequenceMatcher(None, norm_label, brand_clean).ratio(),
        SequenceMatcher(None, norm_alt, brand_clean).ratio(),
    )


def _indicator(indicator: str, module: str, severity: str, score_delta: int, detail: str) -> dict:
    return {
        "indicator": indicator,
        "module": module,
        "severity": severity,
        "score_delta": score_delta,
        "detail": detail,
    }


def analyze_url(url: str, feed_results=None) -> dict:
    """Comprehensive static URL intelligence + ML URL classification + feed evidence."""
    try:
        info = normalize_url(url)
    except ValueError:
        return {
            "module": "url",
            "category": "Insufficient evidence",
            "confidence": 0.15,
            "score": 0,
            "reasons": ["The URL could not be parsed."],
            "features": {},
            "evidence": [],
            "contributing_indicators": [],
            "ml": {"configured": False, "probability": None, "top_terms": [], "error": "Malformed URL"},
        }

    raw = info["raw"]
    host = info["host"]
    is_ip, is_obf_ip = _is_obfuscated_ip(host)
    parts = [p for p in host.split(".") if p]
    tld = parts[-1] if len(parts) >= 2 and not is_ip else ""
    subdomain_count = max(len(parts) - 2, 0) if not is_ip else 0
    host_entropy = round(_shannon_entropy(host), 3)
    path_entropy = round(_shannon_entropy(info["path"]), 3)
    has_non_ascii_host = any(ord(ch) > 127 for ch in info["decoded_host"])
    non_standard_port = info["port"] is not None and info["port"] not in (80, 443)
    digit_ratio = round(sum(ch.isdigit() for ch in host) / max(len(host), 1), 3)

    features = {
        "normalized_url": info["normalized"],
        "length": len(raw),
        "domain_length": len(host),
        "subdomain_count": subdomain_count,
        "tld": tld,
        "risky_tld": tld in RISKY_TLDS,
        "ip_address": is_ip,
        "obfuscated_ip": is_obf_ip,
        "https": info["scheme"] == "https",
        "non_standard_port": non_standard_port,
        "punycode_idn": info["is_punycode"] or has_non_ascii_host,
        "host_entropy": host_entropy,
        "path_entropy": path_entropy,
        "digit_ratio": digit_ratio,
        "suspicious_symbols": sum(raw.count(c) for c in ["@", "-", "_"]),
        "shortener": host in SHORTENER_DOMAINS,
        "executable_path": info["path"].lower().endswith(EXECUTABLE_EXTENSIONS),
        "suspicious_keywords": any(
            k in info["normalized"].lower()
            for k in ["login", "signin", "verify", "secure", "account", "update",
                      "urgent", "confirm", "kyc", "otp", "banking", "wallet", "password", "reset"]
        ),
        "passive_tls_note": "HTTPS scheme present; live certificate handshake is disabled by safe-inspection policy."
        if info["scheme"] == "https"
        else "No HTTPS scheme; traffic would be unencrypted.",
        "domain_age_note": "Passive WHOIS/RDAP age lookup not performed offline.",
    }

    evidence = [
        f"Normalized URL: {info['normalized'][:180]}",
        f"Hostname: {host or '(none)'} (TLD: .{tld or 'none'}, subdomains: {subdomain_count}, entropy: {host_entropy})",
        f"Transport: {'HTTPS' if features['https'] else 'HTTP/missing HTTPS'}"
        + (f" (non-standard port {info['port']})" if non_standard_port else ""),
        f"IP-as-hostname: {'yes' if is_ip else 'obfuscated' if is_obf_ip else 'no'}",
    ]

    reasons, contributing, score = [], [], 0

    def add_signal(ind: str, sev: str, pts: int, reason: str):
        nonlocal score
        score += pts
        reasons.append(reason)
        contributing.append(_indicator(ind, "url", sev, pts, reason))

    if is_ip:
        add_signal("ip_host", "high", 28, "The hostname is a bare IP address.")
    if is_obf_ip:
        add_signal("obfuscated_ip", "high", 32, "The hostname uses an obfuscated numeric/hex IP representation.")
    if not features["https"]:
        add_signal("no_https", "low", 10, "HTTPS is not present.")
    if non_standard_port:
        add_signal("non_standard_port", "medium", 14, f"Uses non-standard port {info['port']}.")
    if features["punycode_idn"]:
        add_signal("idn_homograph", "high", 22, "Uses Punycode or non-ASCII characters in the hostname (possible IDN homograph).")
    if features["shortener"]:
        add_signal("url_shortener", "medium", 16, "The URL uses a known URL shortener.")
    if features["risky_tld"]:
        add_signal("risky_tld", "medium", 15, f"Uses a high-abuse top-level domain (.{tld}).")
    if features["suspicious_keywords"]:
        add_signal("phishing_url_keywords", "medium", 16, "Contains account-security, KYC, OTP, or urgency keywords in URL.")
    if features["executable_path"]:
        add_signal("executable_payload", "high", 24, "URL path points directly to an archive or executable file.")
    if subdomain_count >= 3:
        add_signal("deep_subdomains", "medium", 12, "Unusually deep subdomain structure.")
    if len(raw) > 95:
        add_signal("long_url", "low", 8, "Unusually long URL (>95 characters).")
    if info["has_userinfo"]:
        add_signal("at_userinfo_obfuscation", "high", 24, "Contains '@' or userinfo credentials before the host (classic URL obfuscation).")
    if host_entropy >= 3.85 and len(host) >= 16:
        add_signal("high_domain_entropy", "low", 10, f"High hostname character entropy ({host_entropy}), suggestive of generated domains.")
    if host.count("-") >= 3:
        add_signal("excessive_hyphens", "low", 10, "Hostname contains multiple hyphens often used in phishing domains.")

    ml = ml_predict_url(info["normalized"])
    if ml["configured"]:
        p_mal = ml["probability"]
        evidence.append(f"URL ML classifier P(malicious) = {p_mal:.3f}")
        if ml["top_terms"]:
            evidence.append("URL ML n-grams: " + ", ".join(ml["top_terms"][:5]))
        if p_mal >= 0.75:
            add_signal("url_ml_high", "high", 20, f"URL character n-gram ML classifier flagged high malicious similarity ({p_mal:.0%}).")
        elif p_mal >= 0.55:
            add_signal("url_ml_moderate", "medium", 10, f"URL character n-gram ML classifier indicated elevated risk ({p_mal:.0%}).")
    else:
        evidence.append("URL ML classifier not configured; lexical signals only.")

    score = min(score, 100)
    if score >= 50:
        category = "Suspicious"
    elif score >= 18:
        category = "Suspicious"
    elif ml["configured"] and (ml["probability"] or 0.0) < 0.25 and score == 0:
        category = "Likely legitimate"
        reasons = ["No lexical risk signals were detected and URL ML score is low; verify sender independently."]
    else:
        category = "Insufficient evidence"
        if not reasons:
            reasons = ["No strong lexical URL indicators were found; this is not proof of legitimacy."]

    # Evidence completeness for URL module
    feed_available = any(f.get("status") in ("Known malicious", "No match") for f in (feed_results or []))
    confidence = 0.35 + (0.20 if ml["configured"] else 0.0) + (0.25 if feed_available else 0.0) + (0.10 if score >= 25 else 0.0)

    for feed in (feed_results or []):
        if feed.get("status") == "Known malicious":
            category = "Known malicious"
            score = max(score, 92)
            confidence = 0.95
            reason = f"Listed as known malicious by {feed['source']} threat intelligence feed."
            reasons.append(reason)
            contributing.append(_indicator(f"feed_{feed['source'].lower()}", "url", "critical", 45, reason))
        elif feed.get("status") == "No match" and category in ("Insufficient evidence", "Likely legitimate"):
            reasons.append(f"No match in the {feed['source']} feed (absence from a feed is not proof of safety).")
        elif feed.get("status") in ("Unavailable", "Rate limited"):
            evidence.append(f"{feed['source']} feed status: {feed['status']} ({feed.get('details', '')})")

    return {
        "module": "url",
        "category": category,
        "confidence": round(min(confidence, 0.98), 3),
        "score": min(score, 100),
        "normalized_url": info["normalized"],
        "reasons": list(dict.fromkeys(reasons)),
        "features": features,
        "evidence": evidence,
        "contributing_indicators": contributing,
        "ml": ml,
    }


def _detect_language(text: str) -> tuple[str, list[str]]:
    has_tamil_script = any("\u0b80" <= ch <= "\u0bff" for ch in text)
    latin_tokens = re.findall(r"[a-zA-Z]+", text.lower())
    tanglish_hits = sorted({tok for tok in latin_tokens if tok in TANGLISH_TOKENS})
    tamil_chars = sum(1 for ch in text if "\u0b80" <= ch <= "\u0bff")
    latin_chars = sum(1 for ch in text if "a" <= ch.lower() <= "z")

    if has_tamil_script:
        if latin_chars > 5 or tanglish_hits:
            return "tamil-english code-mixed", tanglish_hits
        if tamil_chars > 0:
            return "tamil", tanglish_hits
    if len(tanglish_hits) >= 2:
        return "tamil-english code-mixed (transliterated)", tanglish_hits
    return "english", tanglish_hits


def _detect_channel_hint(text: str) -> str:
    low = text.lower()
    if any(tok in low for tok in ("subject:", "from:", "reply-to:", "dear customer", "sincerely,", "regards,")) or len(text) > 280:
        return "email"
    if any(tok in low for tok in ("sms", "otp", "upi", "parcel", "kyc", "recharge", "pnr")) or len(text) <= 220:
        return "sms"
    return "message"


def analyze_message(text: str) -> dict:
    """Rule-based + NLP ML message analysis supporting English, Tamil, and Tanglish."""
    low = text.lower()
    matches = lambda terms: [t for t in terms if t.lower() in low]
    urgency = matches(URGENCY)
    secrets = matches(SECRETS)
    payment = matches(PAYMENT)
    threat = matches(THREAT)
    impersonation = matches(IMPERSONATION_CUES)
    indicators = extract_indicators(text)
    language, tanglish_hits = _detect_language(text)
    channel_hint = _detect_channel_hint(text)

    evidence = [
        f"Language detected: {language}",
        f"Channel profile: {channel_hint}",
    ]
    if tanglish_hits:
        evidence.append("Transliterated Tamil (Tanglish) tokens: " + ", ".join(tanglish_hits[:6]))

    reasons, contributing, score = [], [], 0

    def add_signal(ind: str, sev: str, pts: int, reason: str, detail: str):
        nonlocal score
        score += pts
        reasons.append(reason)
        contributing.append(_indicator(ind, "message", sev, pts, detail))

    if urgency:
        evidence.append("Urgency language: " + ", ".join(urgency[:5]))
        add_signal("urgency_language", "medium", 18,
                   "Uses urgency or forced-action language.",
                   "Matched urgency cues: " + ", ".join(urgency[:5]))
    if secrets:
        evidence.append("Secret/OTP request: " + ", ".join(secrets[:5]))
        add_signal("credential_otp_solicitation", "high", 28,
                   "Requests credentials, PIN, CVV, or OTP.",
                   "Matched sensitive credential terms: " + ", ".join(secrets[:5]))
    if payment:
        evidence.append("Payment/reward manipulation: " + ", ".join(payment[:5]))
        add_signal("payment_lure", "medium", 14,
                   "Contains financial, fee, refund, or reward/lottery manipulation.",
                   "Matched payment/reward terms: " + ", ".join(payment[:5]))
    if threat:
        evidence.append("Threatening language: " + ", ".join(threat[:4]))
        add_signal("account_threat", "medium", 16,
                   "Contains threatening account-suspension or legal-action language.",
                   "Matched threat phrases: " + ", ".join(threat[:4]))
    if impersonation:
        evidence.append("Authority/service impersonation cues: " + ", ".join(impersonation[:4]))
        add_signal("social_engineering_authority", "medium", 12,
                   "Uses customer-support, authority, or KYC impersonation phrasing.",
                   "Matched authority/support cues: " + ", ".join(impersonation[:4]))
    if indicators["urls"]:
        evidence.append(f"Contains {len(indicators['urls'])} embedded URL(s)")
        add_signal("embedded_url", "low", 10,
                   "Contains embedded link(s) directing the recipient externally.",
                   ", ".join(indicators["urls"][:3]))
    if indicators["phones"]:
        evidence.append("Callback phone entity present: " + ", ".join(indicators["phones"][:2]))
        if urgency or secrets or payment:
            add_signal("callback_phone_lure", "low", 8,
                       "Provides a callback phone number alongside social-engineering pressure.",
                       ", ".join(indicators["phones"][:2]))
    if indicators["emails"]:
        evidence.append("Email address entity present: " + ", ".join(indicators["emails"][:2]))

    ml = ml_predict_text(text)
    ml_probability, top_terms = ml["probability"], ml["top_terms"]
    if ml["configured"]:
        evidence.append(f"ML model P(smish) = {ml_probability:.3f} (TF-IDF + LogisticRegression baseline)")
        if top_terms:
            evidence.append("Model-influencing terms: " + ", ".join(top_terms[:6]))
        if ml_probability >= 0.72:
            add_signal("nlp_ml_high", "high", 22,
                       f"NLP classifier scored high phishing likelihood ({ml_probability:.0%}).",
                       "Top model terms: " + ", ".join(top_terms[:5]))
        elif ml_probability >= 0.50:
            add_signal("nlp_ml_moderate", "medium", 12,
                       f"NLP classifier scored elevated phishing likelihood ({ml_probability:.0%}).",
                       "Top model terms: " + ", ".join(top_terms[:5]))
    else:
        evidence.append("ML message model not configured; analysis used lexical rules only.")
        if ml.get("error"):
            reasons.append(f"ML baseline unavailable: {ml['error']}")

    score = min(score, 100)
    if score >= 25:
        category = "Suspicious"
    elif ml["configured"] and (ml_probability or 0.0) < 0.30 and score == 0:
        category = "Likely legitimate"
        reasons = ["No strong social-engineering indicators were found."]
    elif score > 0:
        category = "Suspicious"
    else:
        category = "Likely legitimate"
        reasons = ["No strong social-engineering indicators were found."]

    confidence = 0.40 + (0.30 if ml["configured"] else 0.0) + (0.15 if len(contributing) >= 2 else 0.0)
    return {
        "module": "message",
        "category": category,
        "confidence": round(min(confidence, 0.92), 3),
        "score": score,
        "reasons": list(dict.fromkeys(reasons)),
        "evidence": evidence,
        "contributing_indicators": contributing,
        "entities": indicators,
        "language": language,
        "channel_hint": channel_hint,
        "ml": {
            "configured": ml["configured"],
            "probability": ml_probability,
            "top_terms": top_terms,
            "error": ml.get("error"),
        },
    }


def analyze_brand(text: str, brand_references=None) -> dict:
    """Detect explicit brand impersonation, domain mismatch, subdomain spoofing, and typosquatting."""
    low = text.lower()
    if brand_references is None:
        references = [
            {"name": name, "official_domains": ",".join(domains)}
            for name, domains in BRANDS.items()
        ]
    else:
        references = brand_references

    extracted = extract_indicators(text)
    indicator_domains = extracted["domains"]
    evidence, reasons, contributing = [], [], []
    referenced_brands = []
    impersonated_brands = []
    score = 0

    for reference in references:
        name = str(reference.get("name", "")).strip().lower()
        if not name:
            continue
        brand_key = re.sub(r"[^a-z0-9]", "", name)
        official = [
            d.strip().lower().rstrip(".")
            for d in str(reference.get("official_domains", "")).split(",")
            if d.strip()
        ]
        if not official:
            continue

        # Check explicit mention in text (word-boundary for short brand names like sbi)
        if len(name) <= 3:
            text_mentioned = bool(re.search(rf"\b{re.escape(name)}\b", low))
        else:
            text_mentioned = name in low

        domain_hits = []
        for domain in indicator_domains:
            is_official = any(domain == d or domain.endswith("." + d) for d in official)
            if is_official:
                domain_hits.append(("official", domain, 1.0))
                continue

            # Check if official domain or brand appears in subdomain of an unrelated registrable domain
            subdomain_part = ".".join(domain.split(".")[:-2]) if domain.count(".") >= 2 else ""
            if any(off in subdomain_part for off in official) or (
                len(brand_key) >= 3 and brand_key in _normalize_homoglyphs(subdomain_part)
            ):
                domain_hits.append(("subdomain_spoof", domain, 0.95))
                continue

            # Check normalized/homoglyph token similarity on domain labels (even if brand wasn't in prose!)
            labels = domain.split(".")[:-1] or [domain]
            best_sim = 0.0
            token_contained = False
            for lbl in labels:
                norm_lbl = _normalize_homoglyphs(lbl)
                norm_lbl_i = _normalize_homoglyphs(lbl, one_as="i")
                if len(brand_key) >= 4 and (brand_key in norm_lbl or brand_key in norm_lbl_i):
                    token_contained = True
                elif len(brand_key) == 3 and re.search(rf"(?:^|-){re.escape(brand_key)}(?:-|$)", norm_lbl):
                    token_contained = True
                for cand in (lbl, norm_lbl, norm_lbl_i):
                    best_sim = max(best_sim, SequenceMatcher(None, cand, brand_key).ratio())

            if token_contained or best_sim >= 0.75:
                domain_hits.append(("lookalike", domain, round(max(best_sim, 0.82 if token_contained else best_sim), 2)))
            elif text_mentioned:
                domain_hits.append(("mismatch", domain, round(best_sim, 2)))

        if text_mentioned or any(kind != "mismatch" for kind, _, _ in domain_hits):
            referenced_brands.append(name)
            evidence.append(f"Brand reference: {name} (official: {', '.join(official)})")

        for kind, domain, sim in domain_hits:
            if kind == "official":
                evidence.append(f"{domain} matches an official {name} domain.")
            elif kind == "subdomain_spoof":
                impersonated_brands.append(name)
                score += 34
                msg = f"Subdomain spoofing: '{domain}' embeds '{name}' in a subdomain outside official domains."
                evidence.append(msg)
                reasons.append(msg)
                contributing.append(_indicator("brand_subdomain_spoof", "brand", "high", 34, msg))
            elif kind == "lookalike":
                impersonated_brands.append(name)
                score += 30
                msg = f"Lookalike / typosquatting signal: '{domain}' mimics '{name}' ({sim:.0%} normalized similarity) outside official domains."
                evidence.append(msg)
                reasons.append(msg)
                contributing.append(_indicator("brand_lookalike_domain", "brand", "high", 30, msg))
            elif kind == "mismatch":
                impersonated_brands.append(name)
                score += 24
                msg = f"{name} was referenced, but linked domain '{domain}' does not belong to official {name} domains."
                evidence.append(msg)
                reasons.append(msg)
                contributing.append(_indicator("brand_domain_mismatch", "brand", "medium", 24, msg))

    referenced_brands = list(dict.fromkeys(referenced_brands))
    impersonated_brands = list(dict.fromkeys(impersonated_brands))
    score = min(score, 100)

    if not referenced_brands:
        return {
            "module": "brand",
            "category": "Insufficient evidence",
            "confidence": 0.25,
            "score": 0,
            "reasons": ["No trusted-brand reference or lookalike domain was identified."],
            "evidence": [],
            "contributing_indicators": [],
            "brands": [],
            "impersonated_brands": [],
            "domains": indicator_domains,
        }

    suspicious = bool(impersonated_brands)
    if suspicious:
        category = "Suspicious"
        confidence = 0.80
    else:
        category = "Likely legitimate" if any("matches an official" in e for e in evidence) else "Insufficient evidence"
        confidence = 0.55 if category == "Likely legitimate" else 0.35
        reasons = reasons or ["Brand reference matched an official domain or lacked a mismatched domain."]

    return {
        "module": "brand",
        "category": category,
        "confidence": round(confidence, 3),
        "score": score,
        "reasons": list(dict.fromkeys(reasons)),
        "evidence": evidence,
        "contributing_indicators": contributing,
        "brands": referenced_brands,
        "impersonated_brands": impersonated_brands,
        "domains": indicator_domains,
    }


# ---------- Explainable Risk Scoring Engine ----------

def assess_risk(module_results, feed_matches, campaign_confidence):
    """Combine module outputs into an explainable risk assessment.

    Clearly separates:
    - risk_score (0-100): weighted severity score from all observed evidence
    - risk_category: Low (0-24), Medium (25-49), High (50-74), Critical (75-100)
    - threat_probability (0.0-1.0): estimated probability the submission is deceptive/malicious
    - confidence / model_confidence (0.0-1.0): epistemic certainty based on evidence completeness
    - uncertainty: explicit statement of missing or unavailable evidence channels
    """
    all_indicators = []
    seen_ind = set()
    for r in module_results:
        for item in r.get("contributing_indicators", []):
            key = (item["module"], item["indicator"], item["detail"])
            if key not in seen_ind:
                seen_ind.add(key)
                all_indicators.append(item)

    max_module_score = max((r.get("score", 0) for r in module_results), default=0)
    bonus = 0
    suspicious_modules = sum(1 for r in module_results if r.get("category") in ("Suspicious", "Known malicious"))
    if suspicious_modules >= 2:
        bonus += 12
    if campaign_confidence and campaign_confidence >= 0.7:
        bonus += 10
        all_indicators.append(_indicator(
            "cross_channel_campaign", "correlation", "medium", 10,
            f"Linked to related incidents with {campaign_confidence:.0%} correlation confidence.",
        ))

    known_malicious_feed = any(f.get("status") == "Known malicious" for f in (feed_matches or []))
    if known_malicious_feed:
        risk_score = max(92, min(100, max_module_score + bonus))
    else:
        # Combine strongest module score with additive secondary evidence
        other_scores = sorted((r.get("score", 0) for r in module_results), reverse=True)[1:]
        additive = sum(int(s * 0.35) for s in other_scores)
        risk_score = min(100, max_module_score + additive + bonus)

    if known_malicious_feed or risk_score >= 75:
        risk_category = "Critical"
    elif risk_score >= 50:
        risk_category = "High"
    elif risk_score >= 25:
        risk_category = "Medium"
    else:
        risk_category = "Low"

    if known_malicious_feed:
        result_category = "Known malicious"
    elif risk_score >= 20 or suspicious_modules >= 1:
        result_category = "Suspicious"
    elif any(r.get("category") == "Likely legitimate" for r in module_results) and not any(
        r.get("category") == "Suspicious" for r in module_results
    ):
        result_category = "Likely legitimate"
    else:
        result_category = "Insufficient evidence"

    # Threat probability: estimated likelihood of maliciousness (distinct from evidence confidence)
    ml_probs = [
        r["ml"]["probability"]
        for r in module_results
        if isinstance(r.get("ml"), dict) and r["ml"].get("configured") and r["ml"].get("probability") is not None
    ]
    heuristic_prob = risk_score / 100.0
    if known_malicious_feed:
        threat_probability = max(0.95, heuristic_prob)
    elif ml_probs:
        threat_probability = round(min(0.99, 0.55 * heuristic_prob + 0.45 * max(ml_probs)), 4)
    else:
        threat_probability = round(min(0.95, heuristic_prob), 4)

    # Model / evidence confidence: how complete and corroborated our evidence channels are
    module_conf = sum(r.get("confidence", 0.0) for r in module_results) / max(len(module_results), 1)
    if campaign_confidence:
        module_conf = (module_conf * 0.75) + (campaign_confidence * 0.25)
    if known_malicious_feed:
        module_conf = max(module_conf, 0.92)
    evidence_confidence = round(min(0.98, max(0.15, module_conf)), 3)

    uncertainty_parts = []
    ml_modules = [r.get("ml") for r in module_results if isinstance(r.get("ml"), dict)]
    if ml_modules and not any(m.get("configured") for m in ml_modules):
        uncertainty_parts.append("the ML baseline classifier is not configured")
    if not feed_matches or all(f.get("status") in ("Unavailable", "Rate limited") for f in feed_matches):
        uncertainty_parts.append("external threat-feed verification was unavailable or not applicable")
    if campaign_confidence and campaign_confidence < 0.5:
        uncertainty_parts.append("campaign correlation confidence is low")
    uncertainty = (
        "Evidence completeness is limited because " + " and ".join(uncertainty_parts) + "."
        if uncertainty_parts
        else "All available detection modules and threat-intelligence channels contributed to this verdict."
    )

    reasons = []
    for r in module_results:
        reasons.extend(r.get("reasons", []))
    if campaign_confidence:
        reasons.append(f"Cross-channel correlation confidence: {campaign_confidence:.2f}")
    for f in (feed_matches or []):
        if f.get("status") in ("Known malicious", "No match"):
            reasons.append(f"{f['source']}: {f['status']}")

    all_indicators.sort(key=lambda item: item["score_delta"], reverse=True)
    top_names = ", ".join(item["indicator"].replace("_", " ") for item in all_indicators[:4])
    explanation = (
        f"Risk score {risk_score}/100 ({risk_category}) with estimated threat probability "
        f"{round(threat_probability * 100)}% and evidence confidence {round(evidence_confidence * 100)}%."
        + (f" Key drivers: {top_names}." if top_names else " No high-risk indicators triggered.")
    )

    return {
        "risk_score": int(risk_score),
        "risk_category": risk_category,
        "result_category": result_category,
        "threat_probability": round(threat_probability, 4),
        "confidence": evidence_confidence,
        "uncertainty": uncertainty,
        "explanation": explanation,
        "contributing_indicators": all_indicators,
        "reasons": list(dict.fromkeys(reasons)),
    }


RECOMMENDATIONS = {
    "Known malicious": [
        "Do not open, click, or forward the submitted indicator.",
        "Block the URL/domain at your mail gateway, web proxy, or endpoint firewall.",
        "If credentials or OTPs were entered, reset passwords immediately, revoke sessions, and enable MFA.",
        "Escalate to your SOC team and preserve the investigation PDF as incident evidence.",
    ],
    "Suspicious": [
        "Do not click any embedded link or reply with OTPs, PINs, CVVs, or passwords.",
        "Verify the claim independently through the organization's official website or helpline.",
        "Submit for analyst review to confirm or clear the suspicious indicators.",
        "Report scam SMS/calls to the national cyber helpline (e.g., 1930 / Chakshu in India) if confirmed.",
    ],
    "Insufficient evidence": [
        "Treat the content with caution until verified through an independent official channel.",
        "Do not enter credentials or payment information on any linked page.",
        "Cross-check sender identity and domain ownership before trusting the submission.",
    ],
    "Likely legitimate": [
        "No urgent threat indicators were detected from available evidence.",
        "Remain cautious if follow-up messages request OTPs, credentials, or unexpected payments.",
    ],
}
