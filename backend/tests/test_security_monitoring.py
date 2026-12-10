import os
import hashlib
import json
import unittest
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

from app.schemas import EvaluationExample
from app.services.model_evaluation import evaluate_examples
from app.services.safe_url_inspection import validate_inspection_target
from app.services.temporal_monitor import (summarize_drift,
                                           summarize_model_performance)


def evaluation_examples():
    rows = []
    for index in range(10):
        test = index >= 4
        rows.append(EvaluationExample(
            sample_id=hashlib.sha256(f"sample-{index}".encode()).hexdigest(),
            domain=f"site-{index}.example",
            dataset="external" if test else "seed",
            split="test" if test else "train",
            timestamp=("2025-02" if test else "2025-01") + f"-{index + 1:02d}T00:00:00",
            language_group="tamil-english" if index % 2 else "english",
            actual="smish" if index % 2 else "ham",
            predicted="smish" if index % 2 else "ham",
            positive_probability=0.9 if index % 2 else 0.1,
            actual_campaign="campaign-a" if index % 2 else "campaign-b",
            predicted_campaign="campaign-a" if index % 2 else "campaign-b",
        ))
    return rows


class SafeInspectionTests(unittest.TestCase):
    def test_requires_an_explicit_allowlist_and_never_accepts_local_hosts(self):
        with patch.dict(os.environ, {"URL_INSPECTION_ALLOWLIST": ""}):
            self.assertFalse(validate_inspection_target("https://safe.example")[0])
        with patch.dict(os.environ, {"URL_INSPECTION_ALLOWLIST": "safe.example"}):
            self.assertFalse(validate_inspection_target("https://localhost")[0])
            self.assertFalse(validate_inspection_target("https://127.0.0.1")[0])
            self.assertFalse(validate_inspection_target("https://[::1]")[0])
            self.assertFalse(validate_inspection_target("https://2130706433")[0])
            self.assertFalse(validate_inspection_target("http://safe.example")[0])

    def test_allowlist_and_denylist_are_both_enforced(self):
        with patch.dict(os.environ, {
            "URL_INSPECTION_ALLOWLIST": "safe.example",
            "URL_INSPECTION_DENYLIST": "blocked.safe.example",
        }):
            self.assertTrue(validate_inspection_target("https://safe.example")[0])
            self.assertFalse(
                validate_inspection_target("https://blocked.safe.example")[0])
            self.assertFalse(
                validate_inspection_target("https://user@safe.example")[0])
            self.assertFalse(
                validate_inspection_target("https://safe.example:8443")[0])


class EvaluationTests(unittest.TestCase):
    def test_computes_metrics_from_time_separated_domain_aware_examples(self):
        result = evaluate_examples(evaluation_examples(), "smish")
        self.assertTrue(result["protocol"]["domain_aware"])
        self.assertTrue(result["protocol"]["time_separated"])
        self.assertEqual(result["test"]["sample_count"], 6)
        self.assertEqual(result["test"]["accuracy"], 1.0)
        self.assertEqual(result["test"]["pr_auc"], 1.0)
        self.assertIn("precision", result["test"])
        self.assertIn("recall", result["test"])
        self.assertIn("false_positive_rate", result["test"])
        self.assertIn("calibration_error", result["test"])
        self.assertEqual(result["campaign_clustering"]["precision"], 1.0)
        self.assertEqual(result["campaign_clustering"]["recall"], 1.0)
        self.assertIsNotNone(result["tamil_english"])
        self.assertIsNotNone(result["cross_dataset_generalization"])

    def test_rejects_domains_reused_across_data_splits(self):
        rows = evaluation_examples()
        rows[4].domain = rows[0].domain
        with self.assertRaisesRegex(ValueError, "Domain-aware split violation"):
            evaluate_examples(rows, "smish")

    def test_rejects_training_data_that_is_not_earlier_than_test_data(self):
        rows = evaluation_examples()
        rows[0].timestamp = "2025-03-01T00:00:00"
        with self.assertRaisesRegex(ValueError, "Training timestamps"):
            evaluate_examples(rows, "smish")


class DriftMonitorTests(unittest.TestCase):
    def test_alerts_on_large_distribution_change_with_sufficient_windows(self):
        now = datetime(2026, 11, 30)
        analyses = [
            SimpleNamespace(
                created_at=now - timedelta(days=10, minutes=index),
                result_category="Likely legitimate",
                analysis_type="message",
                submitted_content="Hello, how are you?",
            )
            for index in range(5)
        ] + [
            SimpleNamespace(
                created_at=now - timedelta(days=2, minutes=index),
                result_category="Suspicious",
                analysis_type="url",
                submitted_content="https://login.example/account verify OTP urgent",
            )
            for index in range(5)
        ]
        result = summarize_drift(analyses, now)
        self.assertEqual(result["status"], "alert")
        self.assertTrue(result["alerts"])

    def test_does_not_infer_drift_from_small_windows(self):
        result = summarize_drift([], datetime(2026, 11, 30))
        self.assertEqual(result["status"], "insufficient_data")
        self.assertFalse(result["alerts"])

    def test_model_performance_drop_recommends_evaluation_without_claiming_degradation(self):
        def evaluation(score, day):
            return SimpleNamespace(
                model_version="model-v1",
                dataset_names=json.dumps(["external"]),
                metrics=json.dumps({
                    "protocol": {"positive_label": "smish"},
                    "test": {"macro_f1": score},
                }),
                created_at=datetime(2026, 11, day),
            )
        result = summarize_model_performance([evaluation(0.55, 30), evaluation(0.70, 20)])
        self.assertEqual(result["status"], "alert")
        self.assertIn("not proof", result["message"])

    def test_performance_comparison_requires_matching_model_and_dataset(self):
        latest = SimpleNamespace(
            model_version="model-v2",
            dataset_names='["external"]',
            metrics='{"protocol":{"positive_label":"smish"},"test":{"macro_f1":0.5}}',
            created_at=datetime(2026, 11, 30),
        )
        older = SimpleNamespace(
            model_version="model-v1",
            dataset_names='["external"]',
            metrics='{"protocol":{"positive_label":"smish"},"test":{"macro_f1":0.8}}',
            created_at=datetime(2026, 11, 20),
        )
        self.assertEqual(
            summarize_model_performance([latest, older])["status"],
            "insufficient_history",
        )


if __name__ == "__main__":
    unittest.main()
