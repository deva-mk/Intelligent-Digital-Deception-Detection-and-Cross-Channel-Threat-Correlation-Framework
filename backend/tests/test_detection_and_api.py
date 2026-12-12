import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

from app.database import initialize_schema
from app import main
from app.ml import text_model, url_model
from app.models import Brand
from app.schemas import AnalysisRequest, LoginRequest, UserCreate
from app.services import analysis_engine, correlation, feed_connector, report


def _fake_request(path: str = "/api/analyze") -> Request:
    return Request({
        "type": "http",
        "method": "POST",
        "path": path,
        "headers": [],
        "query_string": b"",
        "client": ("127.0.0.1", 50000),
    })


class CoreDetectionTests(unittest.TestCase):
    def test_url_intelligence_detects_ip_obfuscation_shortener_and_risky_tld(self):
        ip_res = analysis_engine.analyze_url("http://192.168.1.50/login/verify-otp")
        self.assertEqual(ip_res["category"], "Suspicious")
        self.assertTrue(ip_res["features"]["ip_address"])
        self.assertGreaterEqual(ip_res["score"], 45)

        obf_res = analysis_engine.analyze_url("http://google.com@evil-login.tk/kyc")
        self.assertTrue(obf_res["features"]["risky_tld"])
        self.assertIn("at_userinfo_obfuscation", [c["indicator"] for c in obf_res["contributing_indicators"]])

        short_res = analysis_engine.analyze_url("https://bit.ly/3xVerify")
        self.assertTrue(short_res["features"]["shortener"])

    def test_phishing_message_and_tamil_english_codemixed_detection(self):
        tamil_mix = analysis_engine.analyze_message(
            "Verify பண்ணுங்க, OTP வரும், urgent ah அனுப்புங்க: http://quick-verify-tamil.tk"
        )
        self.assertEqual(tamil_mix["category"], "Suspicious")
        self.assertEqual(tamil_mix["language"], "tamil-english code-mixed")
        self.assertTrue(tamil_mix["entities"]["urls"])

        tanglish = analysis_engine.analyze_message(
            "Ungal SBI bank account block aagiduchu, udane KYC update pannunga and share OTP"
        )
        self.assertEqual(tanglish["category"], "Suspicious")
        self.assertEqual(tanglish["language"], "tamil-english code-mixed (transliterated)")

        benign_tanglish = analysis_engine.analyze_message(
            "Naalaiku 10 manikku office meeting irukku, marakkama vaanga."
        )
        self.assertEqual(benign_tanglish["language"], "tamil-english code-mixed (transliterated)")
        self.assertEqual(benign_tanglish["category"], "Likely legitimate")

    def test_brand_impersonation_lookalike_and_subdomain_spoofing(self):
        lookalike = analysis_engine.analyze_brand("Please login at http://paypa1-secure-check.xyz/auth")
        self.assertEqual(lookalike["category"], "Suspicious")
        self.assertIn("paypal", lookalike["impersonated_brands"])

        subdomain = analysis_engine.analyze_brand("Verify at https://paypal.com.account-verify.tk/login")
        self.assertEqual(subdomain["category"], "Suspicious")
        self.assertIn("paypal", subdomain["impersonated_brands"])

        official = analysis_engine.analyze_brand("Check your PayPal activity at https://www.paypal.com/signin")
        self.assertEqual(official["category"], "Likely legitimate")
        self.assertEqual(official["impersonated_brands"], [])

    def test_ml_models_load_predict_and_cross_validate(self):
        self.assertTrue(text_model.train())
        self.assertTrue(url_model.train())

        smish_pred = text_model.predict_proba("URGENT: Your SBI account is blocked, send OTP immediately")
        ham_pred = text_model.predict_proba("Are we still meeting for lunch tomorrow at 1pm?")
        self.assertTrue(smish_pred["configured"])
        self.assertGreater(smish_pred["probability"], ham_pred["probability"])

        mal_url = url_model.predict_proba("http://paypal-security-alert.tk/login.php")
        benign_url = url_model.predict_proba("https://www.google.com/search?q=python")
        self.assertTrue(mal_url["configured"])
        self.assertGreater(mal_url["probability"], benign_url["probability"])

        cv = text_model.cross_validate_seed()
        self.assertTrue(cv["configured"])
        self.assertGreaterEqual(cv["accuracy"], 0.80)


class ThreatFeedAndReportTests(unittest.TestCase):
    def setUp(self):
        feed_connector.clear_cache()

    def test_urlhaus_match_rate_limit_timeout_and_cache(self):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "query_status": "ok",
            "url_status": "online",
            "threat": "malware_download",
            "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
        }
        with patch.dict(os.environ, {"URLHAUS_API_URL": "https://urlhaus-api.abuse.ch/v1"}):
            with patch("app.services.feed_connector.httpx.Client") as mock_client:
                mock_client.return_value.__enter__.return_value.post.return_value = mock_resp
                first = feed_connector.lookup_urlhaus("http://evil.example/payload.exe")
                second = feed_connector.lookup_urlhaus("http://evil.example/payload.exe")
        self.assertEqual(first["status"], "Known malicious")
        self.assertFalse(first["cached"])
        self.assertTrue(second["cached"])

        feed_connector.clear_cache()
        rate_resp = MagicMock(status_code=429, headers={"Retry-After": "30"})
        with patch.dict(os.environ, {"URLHAUS_API_URL": "https://urlhaus-api.abuse.ch/v1"}):
            with patch("app.services.feed_connector.httpx.Client") as mock_client:
                mock_client.return_value.__enter__.return_value.post.return_value = rate_resp
                limited = feed_connector.lookup_urlhaus("http://rate.example")
        self.assertEqual(limited["status"], "Rate limited")

        feed_connector.clear_cache()
        with patch.dict(os.environ, {"URLHAUS_API_URL": "https://urlhaus-api.abuse.ch/v1"}):
            with patch("app.services.feed_connector.httpx.Client") as mock_client:
                mock_client.return_value.__enter__.return_value.post.side_effect = httpx.TimeoutException("timeout")
                timed_out = feed_connector.lookup_urlhaus("http://timeout.example")
        self.assertEqual(timed_out["status"], "Unavailable")
        self.assertIn("timed out", timed_out["details"])

        feed_connector.clear_cache()
        unauth_resp = MagicMock(status_code=401)
        with patch.dict(os.environ, {"URLHAUS_API_URL": "https://urlhaus-api.abuse.ch/v1"}):
            with patch("app.services.feed_connector.httpx.Client") as mock_client:
                mock_client.return_value.__enter__.return_value.post.return_value = unauth_resp
                unauth = feed_connector.lookup_urlhaus("http://unauth.example")
        self.assertEqual(unauth["status"], "Unavailable")
        self.assertIn("Auth-Key", unauth["details"])

    def test_pdf_report_escapes_xml_and_handles_tamil_unicode(self):
        from datetime import datetime
        from types import SimpleNamespace
        analysis = SimpleNamespace(
            id=42,
            created_at=datetime(2026, 12, 11, 10, 0, 0),
            analysis_type="combined",
            reviewer_status="pending",
            submitted_content="உங்கள் கணக்கு <script>alert('&')</script> http://paypa1.tk/a&b=1",
            result_category="Suspicious",
            risk_category="High",
            risk_score=68,
            threat_probability=0.74,
            model_confidence=0.81,
            explanation="Score 68/100 due to brand lookalike & urgency.",
            uncertainty="External feed unavailable.",
            contributing_indicators=json.dumps([
                {"indicator": "brand_lookalike_domain", "module": "brand", "severity": "high",
                 "score_delta": 30, "detail": "paypa1.tk <test & verify>"}
            ]),
            evidence_summary="Hostname: paypa1.tk & urgency cues",
            recommendations="Do not open <link> & verify.",
        )
        pdf_bytes = report.build_report(analysis, indicators=["URL: http://paypa1.tk/a&b=1"])
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))
        self.assertGreater(len(pdf_bytes), 1000)


class CorrelationTests(unittest.TestCase):
    def test_cross_channel_correlation_documents_shared_indicators_and_ips(self):
        analyses = [
            {
                "id": 1,
                "analysis_type": "message",
                "submitted_content": "Urgent SBI KYC update at http://198.51.100.12/sbi-kyc",
                "indicators": [
                    {"type": "ip", "value": "198.51.100.12"},
                    {"type": "brand", "value": "sbi"},
                ],
            },
            {
                "id": 2,
                "analysis_type": "url",
                "submitted_content": "http://198.51.100.12/login.html",
                "indicators": [
                    {"type": "ip", "value": "198.51.100.12"},
                ],
            },
            {
                "id": 3,
                "analysis_type": "message",
                "submitted_content": "Hi, lunch tomorrow at 1pm?",
                "indicators": [],
            },
        ]
        edges, _ = correlation.build_relationships(analyses)
        self.assertEqual(len(edges), 1)
        self.assertIn("198.51.100.12", edges[0]["evidence"])
        self.assertIn("Cross-channel link", edges[0]["evidence"])


class BackendWorkflowIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.temp_dir.name) / "workflow_test.sqlite"
        cls.engine = create_engine(
            f"sqlite:///{cls.db_path.as_posix()}",
            connect_args={"check_same_thread": False},
        )
        cls.Session = sessionmaker(autocommit=False, autoflush=False, bind=cls.engine)
        initialize_schema(cls.engine)
        db = cls.Session()
        try:
            db.add_all([
                Brand(name="PayPal", official_domains="paypal.com", category="finance"),
                Brand(name="SBI", official_domains="onlinesbi.sbi,sbi.co.in", category="banking"),
            ])
            db.commit()
        finally:
            db.close()

    @classmethod
    def tearDownClass(cls):
        cls.engine.dispose()
        cls.temp_dir.cleanup()

    def test_auth_analyze_correlation_graph_dashboard_pdf_and_org_isolation(self):
        db = self.Session()
        try:
            with patch.dict(os.environ, {"URLHAUS_API_URL": ""}):
                # Unauthenticated check
                with self.assertRaises(HTTPException) as ctx:
                    main.get_current_user(credentials=None, db=db)
                self.assertEqual(ctx.exception.status_code, 401)

                # Register primary user
                reg = main.register(
                    UserCreate(name="SOC Lead", email="soclead@scamnex.test", password="StrongPassword123!"),
                    _fake_request("/api/auth/register"),
                    db=db,
                )
                user = main.get_current_user(
                    HTTPAuthorizationCredentials(scheme="Bearer", credentials=reg["access_token"]),
                    db=db,
                )

                # Duplicate email rejected
                with self.assertRaises(HTTPException) as dup_ctx:
                    main.register(
                        UserCreate(name="SOC Lead", email="soclead@scamnex.test", password="StrongPassword123!"),
                        _fake_request("/api/auth/register"),
                        db=db,
                    )
                self.assertEqual(dup_ctx.exception.status_code, 409)

                # Wrong password rejected
                with self.assertRaises(HTTPException) as bad_pw:
                    main.login(
                        LoginRequest(email="soclead@scamnex.test", password="wrong"),
                        _fake_request("/api/auth/login"),
                        db=db,
                    )
                self.assertEqual(bad_pw.exception.status_code, 401)

                # Submit combined Tanglish + brand lookalike phishing indicator
                a1 = main.analyze(
                    AnalysisRequest(
                        analysis_type="combined",
                        content="Ungal PayPal account suspend aagum! Udane OTP share pannunga at http://paypa1-alert.tk/verify",
                    ),
                    _fake_request("/api/analyze"),
                    db=db,
                    user=user,
                )
                self.assertGreaterEqual(a1["risk_score"], 50)
                self.assertIn(a1["risk_category"], ("High", "Critical"))
                self.assertEqual(a1["language_hint"], "tamil-english code-mixed (transliterated)")
                self.assertTrue(a1["contributing_indicators"])
                self.assertGreater(a1["threat_probability"], 0)

                # Submit second cross-channel URL sharing the lookalike domain
                a2 = main.analyze(
                    AnalysisRequest(content="http://paypa1-alert.tk/login"),
                    _fake_request("/api/v1/url-analysis"),
                    db=db,
                    user=user,
                )
                self.assertEqual(a2["analysis_type"], "url")
                self.assertIsNotNone(a2["campaign"])

                # Submit benign ham message
                a3 = main.analyze(
                    AnalysisRequest(
                        analysis_type="message",
                        content="Team standup moved to 10:30 am tomorrow in room 4.",
                    ),
                    _fake_request("/api/analyze"),
                    db=db,
                    user=user,
                )
                self.assertEqual(a3["result_category"], "Likely legitimate")

                # Dashboard telemetry reflects persisted rows
                dash = main.dashboard(db=db, user=user)
                self.assertEqual(dash["total"], 3)
                self.assertEqual(dash["safe_submissions"], 1)
                self.assertEqual(dash["threats_detected"], 2)
                self.assertGreaterEqual(dash["campaigns"], 1)
                self.assertTrue(dash["threat_trends"])
                self.assertTrue(dash["cross_channel_activity"])
                self.assertTrue(dash["feed_status"])

                # SQL injection payload in search is harmless literal text
                self.assertEqual(
                    main.list_analyses(q="' OR 1=1 --", status="", category="", risk="", db=db, user=user),
                    [],
                )

                # Domain search locates both correlated analyses
                found = main.list_analyses(q="paypa1-alert.tk", status="", category="", risk="", db=db, user=user)
                self.assertEqual(len(found), 2)

                # Graph contains Campaign, Incident, Domain, URL nodes
                graph_data = main.graph(db=db, user=user)
                types = {el["data"].get("type") for el in graph_data["elements"] if "type" in el["data"]}
                self.assertTrue({"Campaign", "Incident", "Domain", "URL"}.issubset(types))

                # Notifications reflect pending reviews and alerts
                notif = main.notifications(db=db, user=user)
                self.assertGreaterEqual(notif["pending_reviews"], 3)

                # Campaign detail deduplicates incidents
                camp_detail = main.campaign_detail(a2["campaign"]["id"], db=db, user=user)
                self.assertEqual(len(camp_detail["analyses"]), 2)

                # PDF generation returns valid PDF response
                pdf_resp = main.report(a1["id"], db=db, user=user)
                self.assertEqual(pdf_resp.media_type, "application/pdf")
                self.assertTrue(pdf_resp.body.startswith(b"%PDF"))

                # Separate org cannot access primary org's incidents or PDFs
                other_reg = main.register(
                    UserCreate(name="Other Org", email="other@scamnex.test", password="StrongPassword123!"),
                    _fake_request("/api/auth/register"),
                    db=db,
                )
                other_user = main.get_current_user(
                    HTTPAuthorizationCredentials(scheme="Bearer", credentials=other_reg["access_token"]),
                    db=db,
                )
                with self.assertRaises(HTTPException) as iso1:
                    main.get_analysis(a1["id"], db=db, user=other_user)
                self.assertEqual(iso1.exception.status_code, 404)
                with self.assertRaises(HTTPException) as iso2:
                    main.report(a1["id"], db=db, user=other_user)
                self.assertEqual(iso2.exception.status_code, 404)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
