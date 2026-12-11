"""Baseline TF-IDF + LogisticRegression message classifier.

Trained lazily on the first request from the bundled seed dataset
(datasets/message_seed.csv). Exposed with an explicit `configured` flag so the
API never fabricates predictions when the model could not be trained.
"""
import csv
import re
import threading
from pathlib import Path

_lock = threading.Lock()
_state = {
    "pipeline": None,
    "configured": False,
    "error": None,
    "classes": [],
    "sample_count": 0,
    "model_version": "tfidf-lr-v2",
}

ROOT_DIR = next(
    (p for p in (Path(__file__).resolve().parents[3], Path(__file__).resolve().parents[2])
     if (p / "datasets" / "message_seed.csv").exists()),
    Path(__file__).resolve().parents[3],
)
DATASET = ROOT_DIR / "datasets" / "message_seed.csv"
MODEL_PATH = ROOT_DIR / "datasets" / "message_model.joblib"

_URL_TOKEN_RE = re.compile(r"https?://\S+|(?:www\.)?[A-Za-z0-9-]+\.[A-Za-z]{2,}\S*", re.I)
_EMAIL_TOKEN_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_TOKEN_RE = re.compile(r"(?:\+?\d{1,3}[\s-]?)?(?:\d[\s-]?){8,13}")
_NUM_TOKEN_RE = re.compile(r"\b\d{3,}\b")
_SPACE_RE = re.compile(r"\s+")

SUSPICIOUS_PATTERNS = [
    "otp", "verify your account", "account suspended", "click here", "kyc",
    "update payment", "winner", "lottery", "urgent", "blocked", "confirm identity",
    "cvv", "upi pin", "pan", "udane", "pannunga", "anuppunga", "parisu",
    "உங்கள் கணக்கு", "உடனே", "பணம் அனுப்ப", "ஓடிபி", "கடவுச்சொல்", "சரிபார்க்க",
]


def preprocess_text(text: str) -> str:
    """Normalize text for NLP classification while preserving Tamil Unicode script."""
    cleaned = str(text or "")[:5000].strip()
    cleaned = _URL_TOKEN_RE.sub(" __url__ ", cleaned)
    cleaned = _EMAIL_TOKEN_RE.sub(" __email__ ", cleaned)
    cleaned = _PHONE_TOKEN_RE.sub(" __phone__ ", cleaned)
    cleaned = _NUM_TOKEN_RE.sub(" __num__ ", cleaned)
    cleaned = cleaned.lower()
    cleaned = _SPACE_RE.sub(" ", cleaned).strip()
    return cleaned


def _seed_rows():
    if not DATASET.exists():
        return []
    with open(DATASET, encoding="utf-8") as handle:
        return [
            row for row in csv.DictReader(handle)
            if row.get("text") and row.get("label") in ("smish", "ham")
        ]


def _artifact_is_fresh(rows_count: int) -> bool:
    if not MODEL_PATH.exists() or not DATASET.exists():
        return False
    return MODEL_PATH.stat().st_mtime >= DATASET.stat().st_mtime


def train(force: bool = False):
    """Train (or load) the baseline message model. Returns True when usable."""
    with _lock:
        if _state["configured"] and not force:
            return True
        rows = _seed_rows()
        if len(rows) < 10:
            _state["configured"] = False
            _state["error"] = f"Seed dataset missing or too small to train ({DATASET})."
            return False
        try:
            from joblib import dump, load
            from sklearn.feature_extraction.text import TfidfVectorizer
            from sklearn.linear_model import LogisticRegression
            from sklearn.pipeline import FeatureUnion, Pipeline
        except ImportError as exc:
            _state["configured"] = False
            _state["error"] = f"scikit-learn unavailable: {exc}"
            return False

        if not force and _artifact_is_fresh(len(rows)):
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

        texts = [preprocess_text(r["text"]) for r in rows]
        labels = [r["label"] for r in rows]
        try:
            features = FeatureUnion([
                ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2),
                                         min_df=1, sublinear_tf=True)),
                ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5),
                                         min_df=1, sublinear_tf=True)),
            ])
            pipeline = Pipeline([
                ("tfidf", features),
                ("clf", LogisticRegression(max_iter=1000, C=2.5,
                                           class_weight="balanced", random_state=42)),
            ])
            pipeline.fit(texts, labels)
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
            _state["error"] = f"Training failed: {exc}"
            return False


def _extract_top_terms(pipeline, normalized_text: str, raw_text: str):
    try:
        union = pipeline.named_steps["tfidf"]
        clf = pipeline.named_steps["clf"]
        coefs = clf.coef_[0] if hasattr(clf, "coef_") else clf.coef_
        # Positive coefs correspond to classes_[1]
        classes = list(pipeline.classes_)
        sign = 1.0 if len(classes) > 1 and classes[1] == "smish" else -1.0
        features = union.transform([normalized_text])
        names = union.get_feature_names_out()
        present = features.nonzero()[1]
        scored = []
        for idx in present:
            contribution = float(coefs[idx] * features[0, idx] * sign)
            if contribution > 0:
                term = str(names[idx]).split("__", 1)[-1].strip()
                if term and not term.startswith("_"):
                    scored.append((contribution, term))
        scored.sort(reverse=True)
        unique = []
        for _, term in scored:
            if term not in unique:
                unique.append(term)
            if len(unique) >= 6:
                break
        if unique:
            return unique
    except Exception:
        pass
    low = raw_text.lower()
    return [p for p in SUSPICIOUS_PATTERNS if p in low][:6]


def predict_proba(text: str):
    """Return {"configured", "probability", "top_terms", "preprocessed", "error"}.

    probability = P(smish) when configured, else None — never invented.
    """
    if not train():
        return {
            "configured": False,
            "probability": None,
            "top_terms": [],
            "preprocessed": "",
            "error": _state["error"],
        }
    pipeline = _state["pipeline"]
    normalized = preprocess_text(text)
    if not normalized:
        return {
            "configured": True,
            "probability": 0.0,
            "top_terms": [],
            "preprocessed": "",
            "error": None,
        }
    try:
        proba = pipeline.predict_proba([normalized])[0]
        classes = list(pipeline.classes_)
        p_smish = float(proba[classes.index("smish")]) if "smish" in classes else 0.0
        top_terms = _extract_top_terms(pipeline, normalized, text)
        return {
            "configured": True,
            "probability": round(p_smish, 4),
            "top_terms": top_terms,
            "preprocessed": normalized,
            "error": None,
        }
    except Exception as exc:  # pragma: no cover
        return {
            "configured": False,
            "probability": None,
            "top_terms": [],
            "preprocessed": normalized,
            "error": f"Prediction failed: {exc}",
        }


def cross_validate_seed():
    """Compute genuine stratified k-fold metrics on the bundled seed dataset."""
    rows = _seed_rows()
    if len(rows) < 10:
        return {"configured": False, "error": "Seed dataset missing or too small."}
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import StratifiedKFold, cross_val_predict
    from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
    from sklearn.pipeline import FeatureUnion, Pipeline

    texts = [preprocess_text(r["text"]) for r in rows]
    labels = [r["label"] for r in rows]
    pipeline = Pipeline([
        ("tfidf", FeatureUnion([
            ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=1, sublinear_tf=True)),
        ])),
        ("clf", LogisticRegression(max_iter=1000, C=2.5, class_weight="balanced", random_state=42)),
    ])
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    preds = cross_val_predict(pipeline, texts, labels, cv=cv)
    return {
        "configured": True,
        "sample_count": len(rows),
        "cv_folds": 5,
        "accuracy": round(float(accuracy_score(labels, preds)), 4),
        "precision": round(float(precision_score(labels, preds, pos_label="smish", zero_division=0)), 4),
        "recall": round(float(recall_score(labels, preds, pos_label="smish", zero_division=0)), 4),
        "f1": round(float(f1_score(labels, preds, pos_label="smish", zero_division=0)), 4),
    }
