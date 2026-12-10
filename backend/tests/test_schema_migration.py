import unittest

from sqlalchemy import create_engine, text

from app import models
from app.database import initialize_schema


class LegacySchemaMigrationTests(unittest.TestCase):
    def test_existing_shared_workspace_data_is_assigned_to_legacy_organization(self):
        test_engine = create_engine("sqlite:///:memory:")
        with test_engine.begin() as connection:
            connection.execute(text(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, name VARCHAR(120) NOT NULL, "
                "email VARCHAR(255) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL, "
                "role VARCHAR(30), created_at DATETIME)"))
            connection.execute(text(
                "CREATE TABLE campaigns (id INTEGER PRIMARY KEY, name VARCHAR(180) NOT NULL, "
                "description TEXT, confidence FLOAT, first_seen DATETIME, last_seen DATETIME)"))
            connection.execute(text(
                "CREATE TABLE analyses (id INTEGER PRIMARY KEY, analysis_type VARCHAR(30) NOT NULL, "
                "submitted_content TEXT NOT NULL, result_category VARCHAR(40) NOT NULL, "
                "risk_category VARCHAR(20) NOT NULL, model_confidence FLOAT, uncertainty TEXT, "
                "evidence_summary TEXT, reasons TEXT, recommendations TEXT, reviewer_status VARCHAR(30), "
                "campaign_id INTEGER, created_at DATETIME)"))
            connection.execute(text(
                "CREATE TABLE evidence_records (id INTEGER PRIMARY KEY, analysis_id INTEGER, "
                "evidence_type VARCHAR(40) NOT NULL, evidence TEXT NOT NULL, strength VARCHAR(20), "
                "source VARCHAR(100) NOT NULL, provenance TEXT, created_at DATETIME)"))
            connection.execute(text(
                "INSERT INTO users (id, name, email, password_hash, role) "
                "VALUES (1, 'Legacy analyst', 'legacy@example.test', 'hash', 'analyst')"))
            connection.execute(text(
                "INSERT INTO analyses (id, analysis_type, submitted_content, result_category, "
                "risk_category) VALUES (9, 'message', 'legacy incident', 'Suspicious', 'High')"))
            connection.execute(text(
                "INSERT INTO campaigns (id, name) VALUES (4, 'CAMPAIGN-0001')"))
            connection.execute(text(
                "INSERT INTO evidence_records (id, analysis_id, evidence_type, evidence, source) "
                "VALUES (6, 9, 'message', 'legacy evidence', 'legacy engine')"))

        initialize_schema(test_engine)
        with test_engine.connect() as connection:
            user = connection.execute(text(
                "SELECT organization_id, role FROM users WHERE id = 1")).one()
            analysis_org = connection.execute(text(
                "SELECT organization_id FROM analyses WHERE id = 9")).scalar_one()
            campaign_org = connection.execute(text(
                "SELECT organization_id FROM campaigns WHERE id = 4")).scalar_one()
            evidence = connection.execute(text(
                "SELECT evidence_id, collected_at, verification_status, origin "
                "FROM evidence_records WHERE id = 6")).one()
            org_name = connection.execute(text(
                "SELECT name FROM organizations WHERE id = :id"),
                {"id": user.organization_id}).scalar_one()
            self.assertEqual(user.role, "org_admin")
            self.assertEqual(org_name, "SCAMNEX Legacy Workspace")
            self.assertEqual(analysis_org, user.organization_id)
            self.assertEqual(campaign_org, user.organization_id)
            self.assertTrue(evidence.evidence_id.startswith("EV-"))
            self.assertIsNotNone(evidence.collected_at)
            self.assertEqual(evidence.verification_status, "unverified")
            self.assertEqual(evidence.origin, "model")
        test_engine.dispose()


if __name__ == "__main__":
    unittest.main()
