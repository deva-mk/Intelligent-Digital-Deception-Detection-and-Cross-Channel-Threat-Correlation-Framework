"""Baseline TF-IDF + LogisticRegression URL classifier.

Trained lazily from datasets/url_seed.csv. Reports an explicit `configured`
flag and never fabricates predictions if the dataset or model is unavailable.
"""
import csv
import threading
from pathlib import Path
from urllib.parse import urlsplit

_lock = threading.Lock()
_state = {
    "pipeline": None,
    "configured": False,
    "error": None,
    "classes": [],
    "sample_count": 0,
    "model_version": "url-char-lr-v1",
}

ROOT_DIR = next(
    (p for p in (Path(__file__).resolve().parents[3], Path(__file__).resolve().parents[2])
     if (p / "datasets" / "url_seed.csv").exists()),
    Path(__file__).resolve().parents[3],
)
DATASET = ROOT_DIR / "datasets" / "url_seed.csv"
MODEL_PATH = ROOT_DIR / "datasets" / "url_model.joblib"


def normalize_url_for_ml(url: str) -> str:
    raw = str(url or "").strip()
    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urlsplit(candidate)
        scheme = (parsed.scheme or "http").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        path = parsed.path or ""
        query = f"?{parsed.query}" if parsed.query else ""
        return f"{scheme}://{host}{path}{query}"[:1000]
    except ValueError:
        return raw.lower()[:1000]


def _seed_rows():
    if not DATASET.exists():
        return []
    with open(DATASET, encoding="utf-8") as handle:
        return [
            row for row in csv.DictReader(handle)
            if row.get("url") and row.get("label") in ("malicious", "benign")
        ]


def _artifact_is_fresh() -> bool:
    if not MODEL_PATH.exists() or not DATASET.exists():
        return False
    return MODEL_PATH.stat().st_mtime >= DATASET.stat().st_mtime


def train(force: bool = False):
    with _lock:
        if _state["configured"] and not force:
            return True
        rows = _seed_rows()
        if len(rows) < 10:
            _state["configured"] = False
            _state["error"] = f"URL seed dataset missing or too small ({DATASET})."
            return False
        try:
            from joblib import dump, load
            from sklearn.feature_extraction.text import TfidfVectorizer
            from sklearn.linear_model import LogisticRegression
            from sklearn.pipeline import Pipeline
        except ImportError as exc:
            _state["configured"] = False
            _state["error"] = f"scikit-learn unavailable: {exc}"
            return False

        if not force and _artifact_is_fresh():
            try:
                artifact = load(MODEL_PATH)
                if isinstance(artifact, dict) and artifact.get("version") == _state["model_version"]:
                    pipeline = artifact["pipeline"]
                    _state["pipeline"] = pipeline
                    _state["configured"] = True
                    _state["classes"] = list(pipeline.classes_)
                    _state["sample_count"] = artifact.get("sample_count", len(rows))
                    _state["error"] = None
                    return True
            except Exception:
                pass

        urls = [normalize_url_for_ml(r["url"]) for r in rows]
        labels = [r["label"] for r in rows]
        try:
            pipeline = Pipeline([
                ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(2, 5),
                                          min_df=1, sublinear_tf=True)),
                ("clf", LogisticRegression(max_iter=1000, C=3.0,
                                           class_weight="balanced", random_state=42)),
            ])
            pipeline.fit(urls, labels)
            dump({
                "version": _state["model_version"],
                "sample_count": len(rows),
                "pipeline": pipeline,
            }, MODEL_PATH)
            _state["pipeline"] = pipeline
            _state["configured"] = True
            _state["classes"] = list(pipeline.classes_)
            _state["sample_count"] = len(rows)
            _state["error"] = None
            return True
        except Exception as exc:  # pragma: no cover
            _state["configured"] = False
            _state["error"] = f"URL model training failed: {exc}"
            return False


def predict_proba(url: str):
    if not train():
        return {"configured": False, "probability": None, "top_terms": [], "error": _state["error"]}
    pipeline = _state["pipeline"]
    normalized = normalize_url_for_ml(url)
    try:
        proba = pipeline.predict_proba([normalized])[0]
        classes = list(pipeline.classes_)
        p_mal = float(proba[classes.index("malicious")]) if "malicious" in classes else 0.0
        top_terms = []
        try:
            vec = pipeline.named_steps["tfidf"]
            clf = pipeline.named_steps["clf"]
            coefs = clf.coef_[0]
            sign = 1.0 if len(classes) > 1 and classes[1] == "malicious" else -1.0
            feats = vec.transform([normalized])
            names = vec.get_feature_names_out()
            present = feats.nonzero()[1]
            scored = sorted(
                ((float(coefs[i] * feats[0, i] * sign), names[i]) for i in present if coefs[i] * sign > 0),
                reverse=True,
            )[:5]
            top_terms = [t for _, t in scored]
        except Exception:
            pass
        return {
            "configured": True,
            "probability": round(p_mal, 4),
            "top_terms": top_terms,
            "error": None,
        }
    except Exception as exc:  # pragma: no cover
        return {"configured": False, "probability": None, "top_terms": [], "error": f"URL prediction failed: {exc}"}


def cross_validate_seed():
    rows = _seed_rows()
    if len(rows) < 10:
        return {"configured": False, "error": "URL seed dataset missing or too small."}
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
    from sklearn.model_selection import StratifiedKFold, cross_val_predict
    from sklearn.pipeline import Pipeline

    urls = [normalize_url_for_ml(r["url"]) for r in rows]
    labels = [r["label"] for r in rows]
    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(2, 5), min_df=1, sublinear_tf=True)),
        ("clf", LogisticRegression(max_iter=1000, C=3.0, class_weight="balanced", random_state=42)),
    ])
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    preds = cross_val_predict(pipeline, urls, labels, cv=cv)
    return {
        "configured": True,
        "sample_count": len(rows),
        "cv_folds": 5,
        "accuracy": round(float(accuracy_score(labels, preds)), 4),
        "precision": round(float(precision_score(labels, preds, pos_label="malicious", zero_division=0)), 4),
        "recall": round(float(recall_score(labels, preds, pos_label="malicious", zero_division=0)), 4),
        "f1": round(float(f1_score(labels, preds, pos_label="malicious", zero_division=0)), 4),
    }
