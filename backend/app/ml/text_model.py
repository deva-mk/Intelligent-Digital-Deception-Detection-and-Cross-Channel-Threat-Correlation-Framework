"""Baseline TF-IDF + LogisticRegression message classifier.

Trained lazily on the first request from a bundled seed dataset
(datasets/message_seed.csv). Exposed with an explicit `configured` flag so the
API never fabricates predictions when the model could not be trained.
"""
import csv
import threading
from pathlib import Path

_lock = threading.Lock()
_state = {"pipeline": None, "configured": False, "error": None, "classes": []}

DATASET = Path(__file__).resolve().parents[2] / "datasets" / "message_seed.csv"
MODEL_PATH = Path(__file__).resolve().parents[2] / "datasets" / "message_model.joblib"

SUSPICIOUS_PATTERNS = [
    "otp", "verify your account", "account suspended", "click here", "kyc",
    "update payment", "winner", "lottery", " urgent", "blocked", "confirm identity",
    "உங்கள் கணக்கு", "உடனே", "பணம் அனுப்ப", "ஓடிபி", "கடவுச்சொல்",
]


def _seed_rows():
    if not DATASET.exists():
        return []
    with open(DATASET, encoding="utf-8") as handle:
        return [row for row in csv.DictReader(handle)
                if row.get("text") and row.get("label") in ("smish", "ham")]


def train():
    """Train (or load) the baseline model. Returns True when usable."""
    with _lock:
        if _state["configured"]:
            return True
        rows = _seed_rows()
        if len(rows) < 10:
            _state["error"] = "Seed dataset missing or too small to train."
            return False
        try:
            from joblib import dump, load
            from sklearn.feature_extraction.text import TfidfVectorizer
            from sklearn.linear_model import LogisticRegression
            from sklearn.pipeline import Pipeline
        except ImportError as exc:
            _state["error"] = f"scikit-learn unavailable: {exc}"
            return False
        if MODEL_PATH.exists():
            try:
                _state["pipeline"] = load(MODEL_PATH)
                _state["configured"] = True
                _state["classes"] = list(_state["pipeline"].classes_)
                _state["error"] = None
                return True
            except Exception:
                pass
        texts = [r["text"] for r in rows]
        labels = [r["label"] for r in rows]
        try:
            pipeline = Pipeline([
                ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4),
                                          min_df=1, sublinear_tf=True)),
                ("clf", LogisticRegression(max_iter=1000, C=4.0,
                                           class_weight="balanced")),
            ])
            pipeline.fit(texts, labels)
            dump(pipeline, MODEL_PATH)
            _state["pipeline"] = pipeline
            _state["configured"] = True
            _state["classes"] = list(pipeline.classes_)
            _state["error"] = None
            return True
        except Exception as exc:  # pragma: no cover
            _state["error"] = f"Training failed: {exc}"
            return False


def predict_proba(text: str):
    """Return {"configured", "probability", "top_terms", "error"}.

    probability = P(smish) when configured, else None — never invented.
    """
    if not train():
        return {"configured": False, "probability": None,
                "top_terms": [], "error": _state["error"]}
    pipeline = _state["pipeline"]
    try:
        proba = pipeline.predict_proba([text[:5000]])[0]
        classes = list(pipeline.classes_)
        p_smish = float(proba[classes.index("smish")]) if "smish" in classes else 0.0
        top_terms = []
        try:
            vec = pipeline.named_steps["tfidf"]
            clf = pipeline.named_steps["clf"]
            coefs = clf.coef_[0] if hasattr(clf, "coef_") else clf.coef_
            features = vec.transform([text[:5000]])
            present = features.nonzero()[1]
            ranked = sorted(((coefs[i], vec.get_feature_names_out()[i]) for i in present),
                            reverse=True)[:6]
            top_terms = [term for _, term in ranked]
        except Exception:
            top_terms = [p for p in SUSPICIOUS_PATTERNS if p in text.lower()][:6]
        return {"configured": True, "probability": round(p_smish, 4),
                "top_terms": top_terms, "error": None}
    except Exception as exc:  # pragma: no cover
        return {"configured": False, "probability": None,
                "top_terms": [], "error": f"Prediction failed: {exc}"}
