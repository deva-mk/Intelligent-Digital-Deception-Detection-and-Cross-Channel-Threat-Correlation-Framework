import json
from datetime import datetime, timedelta

from app.services.analysis_engine import analyze_url, extract_indicators


MIN_WINDOW_SAMPLES = 5
DRIFT_THRESHOLD = 0.20


def _distribution(analyses):
    features = {
        "result_category": {},
        "analysis_type": {},
        "url_https": 0,
        "url_shortener": 0,
        "url_ip_host": 0,
        "url_suspicious_keywords": 0,
        "message_tamil_script": 0,
        "message_urgency_terms": 0,
        "url_count": 0,
    }
    for analysis in analyses:
        for key, value in (("result_category", analysis.result_category),
                           ("analysis_type", analysis.analysis_type)):
            features[key][value] = features[key].get(value, 0) + 1
        text = analysis.submitted_content or ""
        if any("\u0b80" <= char <= "\u0bff" for char in text):
            features["message_tamil_script"] += 1
        lowered = text.lower()
        if any(word in lowered for word in ("urgent", "immediately", "உடனே", "verify now")):
            features["message_urgency_terms"] += 1
        for url in extract_indicators(text)["urls"]:
            url_features = analyze_url(url).get("features", {})
            features["url_count"] += 1
            features["url_https"] += bool(url_features.get("https"))
            features["url_shortener"] += bool(url_features.get("shortener"))
            features["url_ip_host"] += bool(url_features.get("ip_address"))
            features["url_suspicious_keywords"] += bool(
                url_features.get("suspicious_keywords"))

    count = len(analyses)
    if not count:
        return features
    for key in ("message_tamil_script", "message_urgency_terms"):
        features[key] /= count
    for key in ("url_https", "url_shortener", "url_ip_host", "url_suspicious_keywords"):
        features[key] = features[key] / features["url_count"] if features["url_count"] else 0
    features["result_category"] = {
        key: value / count for key, value in features["result_category"].items()}
    features["analysis_type"] = {
        key: value / count for key, value in features["analysis_type"].items()}
    return features


def summarize_drift(analyses, now=None):
    now = now or datetime.utcnow()
    current_start = now - timedelta(days=7)
    previous_start = now - timedelta(days=14)
    current = [a for a in analyses if current_start <= a.created_at < now]
    previous = [a for a in analyses if previous_start <= a.created_at < current_start]
    result = {
        "window_days": 7,
        "current_sample_count": len(current),
        "previous_sample_count": len(previous),
        "threshold": DRIFT_THRESHOLD,
        "features": [],
        "alerts": [],
        "recommendation": (
            "Run a time-separated evaluation using verified labels before changing or retraining a model."
        ),
    }
    if min(len(current), len(previous)) < MIN_WINDOW_SAMPLES:
        result["status"] = "insufficient_data"
        result["message"] = (
            f"At least {MIN_WINDOW_SAMPLES} investigations are required in each window; "
            "no drift conclusion was made.")
        return result

    current_features = _distribution(current)
    previous_features = _distribution(previous)
    keys = ("result_category", "analysis_type", "url_https", "url_shortener",
            "url_ip_host", "url_suspicious_keywords", "message_tamil_script",
            "message_urgency_terms")
    for key in keys:
        if isinstance(current_features[key], dict):
            names = set(current_features[key]) | set(previous_features[key])
            deltas = {
                name: current_features[key].get(name, 0) - previous_features[key].get(name, 0)
                for name in sorted(names)
            }
            maximum = max((abs(delta) for delta in deltas.values()), default=0)
        else:
            deltas = current_features[key] - previous_features[key]
            maximum = abs(deltas)
        item = {"feature": key, "delta": deltas, "max_absolute_delta": maximum}
        result["features"].append(item)
        if maximum >= DRIFT_THRESHOLD:
            result["alerts"].append({
                "feature": key,
                "max_absolute_delta": maximum,
                "message": "Feature distribution changed; analyst review and time-separated re-evaluation are recommended.",
            })
    result["status"] = "alert" if result["alerts"] else "no_alert"
    result["message"] = (
        "Potential feature drift detected; this is a monitoring signal, not proof of model degradation."
        if result["alerts"] else
        "No monitored feature change crossed the configured threshold; this does not prove model stability."
    )
    return result


def summarize_model_performance(evaluations, threshold=0.10):
    latest = evaluations[0] if evaluations else None
    previous = None
    latest_metrics = json.loads(latest.metrics) if latest else None
    if latest:
        latest_identity = (
            latest.model_version,
            json.loads(latest.dataset_names),
            latest_metrics["protocol"]["positive_label"],
        )
        for candidate in evaluations[1:]:
            candidate_metrics = json.loads(candidate.metrics)
            identity = (
                candidate.model_version,
                json.loads(candidate.dataset_names),
                candidate_metrics["protocol"]["positive_label"],
            )
            if identity == latest_identity:
                previous = candidate
                break
    if not latest or not previous:
        return {
            "status": "insufficient_history",
            "comparison_count": 0,
            "message": "Two evaluations of the same model version, datasets, and positive label are needed for performance monitoring.",
            "recommendation": "Run and record time-separated research evaluations; no performance conclusion was made.",
        }

    previous_metrics = json.loads(previous.metrics)
    latest_f1 = latest_metrics["test"]["macro_f1"]
    previous_f1 = previous_metrics["test"]["macro_f1"]
    delta = latest_f1 - previous_f1
    alert = delta <= -threshold
    return {
        "status": "alert" if alert else "monitored",
        "comparison_count": 2,
        "model_version": latest.model_version,
        "datasets": json.loads(latest.dataset_names),
        "earlier_test_macro_f1": previous_f1,
        "latest_test_macro_f1": latest_f1,
        "delta": delta,
        "threshold": threshold,
        "earlier_evaluated_at": previous.created_at.isoformat(),
        "latest_evaluated_at": latest.created_at.isoformat(),
        "message": (
            "A macro-F1 decrease crossed the review threshold; re-evaluation is recommended. "
            "This is not proof of model degradation."
            if alert else
            "No macro-F1 decrease crossed the review threshold; this does not prove model stability."
        ),
        "recommendation": "Review the time-separated test sets and labels; never retrain automatically.",
    }
