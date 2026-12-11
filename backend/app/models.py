from datetime import datetime
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship
from app.database import Base


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(30), default="analyst")
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class Organization(Base):
    __tablename__ = "organizations"
    id = Column(Integer, primary_key=True)
    name = Column(String(180), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class OrganizationInvitation(Base):
    __tablename__ = "organization_invitations"
    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    email = Column(String(255), nullable=False, index=True)
    token_hash = Column(String(64), unique=True, nullable=False)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    expires_at = Column(DateTime, nullable=False)
    accepted_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class Analysis(Base):
    __tablename__ = "analyses"
    id = Column(Integer, primary_key=True)
    analysis_type = Column(String(30), nullable=False)
    submitted_content = Column(Text, nullable=False)
    result_category = Column(String(40), nullable=False)
    risk_category = Column(String(20), nullable=False)
    risk_score = Column(Integer, default=0)
    threat_probability = Column(Float, default=0.0)
    model_confidence = Column(Float, default=0.0)
    uncertainty = Column(Text, default="")
    explanation = Column(Text, default="")
    contributing_indicators = Column(Text, default="[]")
    evidence_summary = Column(Text, default="")
    reasons = Column(Text, default="")
    recommendations = Column(Text, default="")
    reviewer_status = Column(String(30), default="pending")
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=True, index=True)
    campaign_id = Column(Integer, ForeignKey("campaigns.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    evidence = relationship("EvidenceRecord", back_populates="analysis")
    indicators = relationship("ExtractedIndicator", back_populates="analysis")


class URLRecord(Base):
    __tablename__ = "urls"
    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    url = Column(Text, nullable=False)
    hostname = Column(String(255), nullable=False)
    is_https = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class Domain(Base):
    __tablename__ = "domains"
    id = Column(Integer, primary_key=True)
    name = Column(String(255), unique=True, index=True, nullable=False)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)


class Message(Base):
    __tablename__ = "messages"
    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    original_text = Column(Text, nullable=False)
    language_hint = Column(String(20), default="detected")
    created_at = Column(DateTime, default=datetime.utcnow)


class ExtractedIndicator(Base):
    __tablename__ = "extracted_indicators"
    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    indicator_type = Column(String(40), nullable=False)
    value = Column(Text, nullable=False)
    source = Column(String(100), default="submission")
    created_at = Column(DateTime, default=datetime.utcnow)
    analysis = relationship("Analysis", back_populates="indicators")


class Brand(Base):
    __tablename__ = "brands"
    id = Column(Integer, primary_key=True)
    name = Column(String(120), unique=True, nullable=False)
    official_domains = Column(Text, nullable=False)
    category = Column(String(60), default="general")


class Campaign(Base):
    __tablename__ = "campaigns"
    id = Column(Integer, primary_key=True)
    name = Column(String(180), nullable=False)
    description = Column(Text, default="")
    confidence = Column(Float, default=0.0)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=True, index=True)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)


class CampaignRelationship(Base):
    __tablename__ = "campaign_relationships"
    id = Column(Integer, primary_key=True)
    campaign_id = Column(Integer, ForeignKey("campaigns.id"))
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    evidence = Column(Text, default="")
    confidence = Column(Float, default=0.0)
    created_at = Column(DateTime, default=datetime.utcnow)


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"
    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    evidence_type = Column(String(40), nullable=False)
    evidence = Column(Text, nullable=False)
    strength = Column(String(20), default="weak")
    source = Column(String(100), nullable=False)
    provenance = Column(Text, default="")
    evidence_id = Column(String(80), unique=True, index=True, nullable=True)
    collected_at = Column(DateTime, default=datetime.utcnow)
    verification_status = Column(String(30), default="unverified")
    freshness_status = Column(String(30), default="current")
    origin = Column(String(30), default="model")
    related_campaign_id = Column(Integer, ForeignKey("campaigns.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    analysis = relationship("Analysis", back_populates="evidence")


class ThreatFeedMatch(Base):
    __tablename__ = "threat_feed_matches"
    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    source = Column(String(80), nullable=False)
    indicator = Column(Text, nullable=False)
    match_status = Column(String(30), nullable=False)
    verification_info = Column(Text, default="")
    evidence_id = Column(String(80), unique=True, index=True, nullable=True)
    freshness_status = Column(String(30), default="current")
    origin = Column(String(30), default="external_feed")
    lookup_timestamp = Column(DateTime, default=datetime.utcnow)


class AnalystReview(Base):
    __tablename__ = "analyst_reviews"
    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    reviewer_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    status = Column(String(30), default="pending")
    notes = Column(Text, default="")
    verified_label = Column(String(40), nullable=True)
    evidence = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=True, index=True)
    actor_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    action = Column(String(100), nullable=False)
    resource_type = Column(String(80), nullable=False)
    resource_id = Column(String(100), nullable=True)
    details = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.utcnow)


class ModelEvaluation(Base):
    __tablename__ = "model_evaluations"
    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    evaluator_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    model_version = Column(String(80), nullable=False)
    sample_count = Column(Integer, nullable=False)
    dataset_names = Column(Text, nullable=False)
    metrics = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class GeneratedReport(Base):
    __tablename__ = "generated_reports"
    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    title = Column(String(180), nullable=False)
    file_path = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
