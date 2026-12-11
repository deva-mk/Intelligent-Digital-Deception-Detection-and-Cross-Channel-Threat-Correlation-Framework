import os
import uuid
from datetime import datetime
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./scamnex.db")
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def initialize_schema(target_engine=None):
    target_engine = target_engine or engine
    Base.metadata.create_all(bind=target_engine)
    additions = {
        "users": {"organization_id": "INTEGER"},
        "analyses": {
            "organization_id": "INTEGER",
            "risk_score": "INTEGER DEFAULT 0",
            "threat_probability": "FLOAT DEFAULT 0.0",
            "explanation": "TEXT DEFAULT ''",
            "contributing_indicators": "TEXT DEFAULT '[]'",
        },
        "campaigns": {"organization_id": "INTEGER"},
        "evidence_records": {
            "evidence_id": "VARCHAR(80)",
            "collected_at": "DATETIME",
            "verification_status": "VARCHAR(30) DEFAULT 'unverified'",
            "freshness_status": "VARCHAR(30) DEFAULT 'current'",
            "origin": "VARCHAR(30) DEFAULT 'model'",
            "related_campaign_id": "INTEGER",
        },
        "analyst_reviews": {
            "verified_label": "VARCHAR(40)",
            "evidence": "TEXT DEFAULT ''",
        },
        "threat_feed_matches": {
            "evidence_id": "VARCHAR(80)",
            "freshness_status": "VARCHAR(30) DEFAULT 'current'",
            "origin": "VARCHAR(30) DEFAULT 'external_feed'",
        },
        "model_evaluations": {
            "model_version": "VARCHAR(80) DEFAULT 'unspecified'",
        },
    }
    with target_engine.begin() as connection:
        inspector = inspect(connection)
        for table_name, columns in additions.items():
            existing = {column["name"] for column in inspector.get_columns(table_name)}
            for name, sql_type in columns.items():
                if name not in existing:
                    connection.execute(text(
                        f"ALTER TABLE {table_name} ADD COLUMN {name} {sql_type}"))
        connection.execute(text(
            "UPDATE evidence_records SET collected_at = COALESCE(created_at, :now) "
            "WHERE collected_at IS NULL"),
            {"now": datetime.utcnow()})
        for evidence_row in connection.execute(text(
                "SELECT id FROM evidence_records WHERE evidence_id IS NULL")).fetchall():
            connection.execute(text(
                "UPDATE evidence_records SET evidence_id = :evidence_id WHERE id = :id"),
                {"evidence_id": f"EV-{uuid.uuid4().hex}", "id": evidence_row.id})
        for feed_row in connection.execute(text(
                "SELECT id, match_status FROM threat_feed_matches "
                "WHERE evidence_id IS NULL")).fetchall():
            connection.execute(text(
                "UPDATE threat_feed_matches SET evidence_id = :evidence_id, "
                "freshness_status = :freshness_status, origin = 'external_feed' "
                "WHERE id = :id"),
                {"evidence_id": f"EV-{uuid.uuid4().hex}",
                 "freshness_status": "unknown" if feed_row.match_status == "Unavailable" else "current",
                 "id": feed_row.id})
        connection.execute(text(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_evidence_records_evidence_id "
            "ON evidence_records (evidence_id)"))
        connection.execute(text(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_threat_feed_matches_evidence_id "
            "ON threat_feed_matches (evidence_id)"))
        connection.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_users_organization_id ON users (organization_id)"))
        connection.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_analyses_organization_id ON analyses (organization_id)"))
        connection.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_campaigns_organization_id ON campaigns (organization_id)"))
        legacy_users = connection.execute(text(
            "SELECT id FROM users WHERE organization_id IS NULL ORDER BY id")).fetchall()
        if legacy_users:
            legacy_name = "SCAMNEX Legacy Workspace"
            organization_id = connection.execute(text(
                "SELECT id FROM organizations WHERE name = :name ORDER BY id LIMIT 1"),
                {"name": legacy_name}).scalar()
            if organization_id is None:
                connection.execute(text(
                    "INSERT INTO organizations (name, created_at) VALUES (:name, :created_at)"),
                    {"name": legacy_name, "created_at": datetime.utcnow()})
                organization_id = connection.execute(text(
                    "SELECT id FROM organizations WHERE name = :name ORDER BY id DESC LIMIT 1"),
                    {"name": legacy_name}).scalar_one()
            connection.execute(text(
                "UPDATE users SET organization_id = :organization_id "
                "WHERE organization_id IS NULL"),
                {"organization_id": organization_id})
            connection.execute(text(
                "UPDATE users SET role = 'org_admin' WHERE id = :user_id "
                "AND role = 'analyst'"),
                {"user_id": legacy_users[0][0]})
            connection.execute(text(
                "UPDATE analyses SET organization_id = :organization_id "
                "WHERE organization_id IS NULL"),
                {"organization_id": organization_id})
            connection.execute(text(
                "UPDATE campaigns SET organization_id = :organization_id "
                "WHERE organization_id IS NULL"),
                {"organization_id": organization_id})
