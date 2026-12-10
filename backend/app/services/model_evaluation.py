from collections import defaultdict
from math import comb
from datetime import datetime


def _as_datetime(value):
    normalized = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    return parsed.replace(tzinfo=None) if parsed.tzinfo else parsed


def _classification_metrics(rows, positive_label):
    from sklearn.metrics import (accuracy_score, average_precision_score,
                                 confusion_matrix, precision_score, recall_score,
                                 f1_score)

    labels = sorted({row.actual for row in rows} | {row.predicted for row in rows})
    actual = [row.actual for row in rows]
    predicted = [row.predicted for row in rows]
    positive_actual = [int(value == positive_label) for value in actual]
    probabilities = [row.positive_probability for row in rows]
    auc = None
    if len(set(positive_actual)) > 1:
        auc = float(average_precision_score(positive_actual, probabilities))

    bins = defaultdict(list)
    for truth, probability in zip(positive_actual, probabilities):
        index = min(int(probability * 10), 9)
        bins[index].append((truth, probability))
    calibration_error = sum(
        len(bucket) / len(rows) * abs(
            sum(truth for truth, _ in bucket) / len(bucket)
            - sum(prob for _, prob in bucket) / len(bucket))
        for bucket in bins.values())

    tn, fp, fn, tp = confusion_matrix(
        positive_actual,
        [int(value == positive_label) for value in predicted],
        labels=[0, 1],
    ).ravel()
    return {
        "sample_count": len(rows),
        "accuracy": float(accuracy_score(actual, predicted)),
        "precision": float(precision_score(actual, predicted, average="macro",
                                           labels=labels, zero_division=0)),
        "recall": float(recall_score(actual, predicted, average="macro",
                                     labels=labels, zero_division=0)),
        "macro_f1": float(f1_score(actual, predicted, average="macro",
                                   labels=labels, zero_division=0)),
        "pr_auc": auc,
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else None,
        "calibration_error": float(calibration_error),
    }


def _campaign_pair_metrics(rows):
    if len(rows) < 2 or any(not row.actual_campaign or not row.predicted_campaign
                            for row in rows):
        return None
    actual_groups = defaultdict(int)
    predicted_groups = defaultdict(int)
    intersections = defaultdict(int)
    for row in rows:
        actual_groups[row.actual_campaign] += 1
        predicted_groups[row.predicted_campaign] += 1
        intersections[(row.actual_campaign, row.predicted_campaign)] += 1
    actual_pairs = sum(comb(count, 2) for count in actual_groups.values())
    predicted_pairs = sum(comb(count, 2) for count in predicted_groups.values())
    true_positive_pairs = sum(comb(count, 2) for count in intersections.values())
    return {
        "pair_count": comb(len(rows), 2),
        "precision": (true_positive_pairs / predicted_pairs) if predicted_pairs else 0.0,
        "recall": (true_positive_pairs / actual_pairs) if actual_pairs else 0.0,
    }


def evaluate_examples(examples, positive_label):
    if len({row.sample_id for row in examples}) != len(examples):
        raise ValueError("Evaluation examples must be deduplicated by unique sample_id.")

    domain_splits = {}
    timestamps = {}
    for row in examples:
        timestamp = _as_datetime(row.timestamp)
        timestamps[row.sample_id] = timestamp
        key = row.domain.strip().lower().rstrip(".")
        prior_split = domain_splits.setdefault(key, row.split)
        if prior_split != row.split:
            raise ValueError(
                f"Domain-aware split violation: {row.domain} occurs in multiple splits.")

    train = [row for row in examples if row.split == "train"]
    test = [row for row in examples if row.split == "test"]
    if not train or not test:
        raise ValueError("Provide both training-reference and time-separated test rows.")
    latest_train = max(timestamps[row.sample_id] for row in train)
    earliest_test = min(timestamps[row.sample_id] for row in test)
    if latest_train >= earliest_test:
        raise ValueError("Training timestamps must precede every test timestamp.")

    all_test_metrics = _classification_metrics(test, positive_label)
    by_language = defaultdict(list)
    for row in test:
        by_language[row.language_group.strip().lower()].append(row)
    subgroup_metrics = {
        group: _classification_metrics(rows, positive_label)
        for group, rows in sorted(by_language.items())
    }
    tamil_english_rows = [
        row for row in test
        if any(tag in row.language_group.lower()
               for tag in ("tamil-english", "tamil_english", "ta-en", "ta_en"))
    ]

    test_datasets = sorted({row.dataset for row in test})
    train_datasets = {row.dataset for row in train}
    unseen_dataset_rows = [row for row in test if row.dataset not in train_datasets]
    cross_dataset = (
        _classification_metrics(unseen_dataset_rows, positive_label)
        if unseen_dataset_rows else None
    )
    ordered_test = sorted(test, key=lambda row: timestamps[row.sample_id])
    temporal = None
    if len(ordered_test) >= 4:
        midpoint = len(ordered_test) // 2
        temporal = {
            "earlier_test": _classification_metrics(ordered_test[:midpoint], positive_label),
            "later_test": _classification_metrics(ordered_test[midpoint:], positive_label),
        }

    return {
        "protocol": {
            "deduplicated_by": "sample_id",
            "domain_aware": True,
            "time_separated": True,
            "latest_training_timestamp": latest_train.isoformat(),
            "earliest_test_timestamp": earliest_test.isoformat(),
            "positive_label": positive_label,
        },
        "test": all_test_metrics,
        "subgroups": subgroup_metrics,
        "tamil_english": (
            _classification_metrics(tamil_english_rows, positive_label)
            if tamil_english_rows else None
        ),
        "campaign_clustering": _campaign_pair_metrics(test),
        "temporal_generalization": temporal,
        "cross_dataset_generalization": cross_dataset,
        "datasets": {
            "training": sorted(train_datasets),
            "test": test_datasets,
            "unseen_test_datasets": sorted(
                {row.dataset for row in unseen_dataset_rows}),
        },
        "interpretation": (
            "Metrics are calculated only from the supplied labeled examples and predictions. "
            "They do not establish superiority or represent an independently verified benchmark."
        ),
    }
