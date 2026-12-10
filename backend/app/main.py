import os
import hashlib
import json
import re
import secrets
import uuid
from datetime import datetime, timedelta

from dotenv import load_dotenv

load_dotenv()

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError
from sqlalchemy import or_
from sqlalchemy.orm import Session
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.database import SessionLocal, engine, get_db, initialize_schema
from app.models import (Analysis, AnalystReview, AuditLog, Brand, Campaign,
                        CampaignRelationship, EvidenceRecord,
                        ExtractedIndicator, GeneratedReport, Message,
                        ModelEvaluation, Organization, OrganizationInvitation,
                        ThreatFeedMatch, URLRecord, User)
from app.schemas import (AnalysisRequest, AnalystReviewRequest, EvaluationRequest,
                         BrandReferenceRequest, LoginRequest, OrganizationInvitationAcceptRequest,
                         OrganizationInvitationRequest, SafeUrlInspectionRequest, UserCreate)
from app.security import create_token, decode_token, hash_password, verify_password
from app.services.analysis_engine import (RECOMMENDATIONS, analyze_brand,
                                          analyze_message, analyze_url,
                                          assess_risk, extract_indicators)
from app.services.correlation import assign_campaigns, build_relationships
from app.services.feed_connector import lookup_indicator
from app.services.report import build_report
from app.services.model_evaluation import evaluate_examples
from app.services.safe_url_inspection import DISABLED_REASON, validate_inspection_target
from app.services.temporal_monitor import (summarize_drift,
                                           summarize_model_performance)

initialize_schema()
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(title="SCAMNEX API", version="1.0.0")
app.state.limiter = limiter


@app.exception_handler(RateLimitExceeded)
def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    from fastapi.responses import JSONResponse
    return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded. Please slow down."})


allowed_origins = [x.strip() for x in os.getenv(
    "CORS_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173,http://127.0.0.1:5174,"
    "https://localhost,scamnex://app",
).split(",")]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
bearer = HTTPBearer(auto_error=False)


def seed_brands():
    db = SessionLocal()
    try:
        if db.query(Brand).count() == 0:
            db.add_all([
                Brand(name="Google", official_domains="google.com", category="technology"),
                Brand(name="Microsoft", official_domains="microsoft.com,office.com,live.com", category="technology"),
                Brand(name="Apple", official_domains="apple.com,icloud.com", category="technology"),
                Brand(name="Amazon", official_domains="amazon.com,amazon.in", category="retail"),
                Brand(name="PayPal", official_domains="paypal.com", category="finance"),
                Brand(name="Netflix", official_domains="netflix.com", category="media"),
                Brand(name="SBI", official_domains="onlinesbi.sbi,sbi.co.in", category="banking"),
                Brand(name="HDFC", official_domains="hdfcbank.com", category="banking"),
                Brand(name="ICICI", official_domains="icicibank.com", category="banking"),
                Brand(name="Axis Bank", official_domains="axisbank.com", category="banking"),
                Brand(name="Airtel", official_domains="airtel.in", category="telecom"),
                Brand(name="Flipkart", official_domains="flipkart.com", category="retail"),
            ])
            db.commit()
    finally:
        db.close()


seed_brands()


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer),
                     db: Session = Depends(get_db)):
    if credentials is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    try:
        user_id = decode_token(credentials.credentials)
    except (JWTError, KeyError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid or expired authentication token")
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    if not user.organization_id:
        organization = Organization(name=f"{user.name}'s organization")
        db.add(organization)
        db.flush()
        user.organization_id = organization.id
        user.role = "org_admin"
        db.commit()
        db.refresh(user)
    return user


def require_org_admin(user: User = Depends(get_current_user)):
    if user.role != "org_admin":
        raise HTTPException(status_code=403, detail="Organization administrator role required")
    return user


def audit(db, user, action, resource_type, resource_id=None, details=""):
    db.add(AuditLog(
        organization_id=user.organization_id,
        actor_id=user.id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        details=str(details)[:2000],
    ))


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "SCAMNEX API"}


@app.post("/api/auth/register")
@limiter.limit("10/minute")
def register(payload: UserCreate, request: Request, db: Session = Depends(get_db)):
    email = payload.email.lower().strip()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=422, detail="A valid email address is required")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="An account with this email already exists")
    organization = Organization(
        name=(payload.organization_name or f"{payload.name.strip()}'s organization").strip())
    db.add(organization)
    db.flush()
    user = User(name=payload.name.strip(), email=email,
                password_hash=hash_password(payload.password),
                role="org_admin", organization_id=organization.id)
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"access_token": create_token(user.id), "token_type": "bearer",
            "user": {"id": user.id, "name": user.name, "email": user.email, "role": user.role}}


@app.post("/api/auth/login")
@limiter.limit("10/minute")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.lower().strip()).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    return {"access_token": create_token(user.id), "token_type": "bearer",
            "user": {"id": user.id, "name": user.name, "email": user.email, "role": user.role}}


@app.get("/api/organization/summary")
def organization_summary(db: Session = Depends(get_db),
                         user: User = Depends(get_current_user)):
    analyses = db.query(Analysis).filter(
        Analysis.organization_id == user.organization_id).all()
    campaigns = db.query(Campaign).filter(
        Campaign.organization_id == user.organization_id).count()
    return {
        "organization": db.query(Organization).get(user.organization_id).name,
        "role": user.role,
        "analysts": db.query(User).filter(User.organization_id == user.organization_id).count(),
        "incidents": len(analyses),
        "campaigns": campaigns,
        "awaiting_review": sum(a.reviewer_status == "pending" for a in analyses),
    }


@app.post("/api/organization/invitations")
def create_organization_invitation(
        payload: OrganizationInvitationRequest,
        db: Session = Depends(get_db),
        user: User = Depends(require_org_admin)):
    email = payload.email.lower().strip()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HTTPException(status_code=422, detail="A valid email address is required")
    token = secrets.token_urlsafe(32)
    invitation = OrganizationInvitation(
        organization_id=user.organization_id,
        email=email,
        token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
        created_by=user.id,
        expires_at=datetime.utcnow() + timedelta(hours=24),
    )
    db.add(invitation)
    audit(db, user, "organization.invitation_created", "organization", user.organization_id,
          "One-time invitation issued; acceptance requires the matching account email.")
    db.commit()
    return {"token": token, "email": email, "expires_at": invitation.expires_at.isoformat(),
            "delivery": "Share this one-time code with the invited analyst through a trusted channel."}


@app.post("/api/organization/invitations/accept")
def accept_organization_invitation(
        payload: OrganizationInvitationAcceptRequest,
        db: Session = Depends(get_db),
        user: User = Depends(get_current_user)):
    token_hash = hashlib.sha256(payload.token.encode("utf-8")).hexdigest()
    invitation = db.query(OrganizationInvitation).filter(
        OrganizationInvitation.token_hash == token_hash,
        OrganizationInvitation.accepted_at.is_(None),
        OrganizationInvitation.expires_at > datetime.utcnow()).first()
    if not invitation or invitation.email.lower() != user.email.lower():
        raise HTTPException(status_code=404, detail="A valid invitation for this account was not found")
    existing_analyses = db.query(Analysis).filter(
        Analysis.organization_id == user.organization_id).count()
    if existing_analyses:
        raise HTTPException(
            status_code=409,
            detail="This account has investigation history. Use a separate analyst account to preserve its workspace.")
    old_organization_id = user.organization_id
    user.organization_id = invitation.organization_id
    user.role = "analyst"
    invitation.accepted_at = datetime.utcnow()
    audit(db, user, "organization.invitation_accepted", "organization",
          invitation.organization_id, f"previous_organization_id={old_organization_id}")
    db.commit()
    return {"organization_id": user.organization_id, "role": user.role}


@app.get("/api/organization/audit")
def organization_audit(db: Session = Depends(get_db),
                       user: User = Depends(require_org_admin)):
    rows = db.query(AuditLog).filter(
        AuditLog.organization_id == user.organization_id
    ).order_by(AuditLog.created_at.desc()).limit(200).all()
    return [{
        "actor_id": row.actor_id,
        "action": row.action,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "details": row.details,
        "created_at": row.created_at.isoformat(),
    } for row in rows]


def serialize_analysis(analysis, db):
    indicators = db.query(ExtractedIndicator).filter(ExtractedIndicator.analysis_id == analysis.id).all()
    evidence = db.query(EvidenceRecord).filter(EvidenceRecord.analysis_id == analysis.id).all()
    feed = db.query(ThreatFeedMatch).filter(ThreatFeedMatch.analysis_id == analysis.id).all()
    campaign = None
    if analysis.campaign_id:
        c = db.query(Campaign).get(analysis.campaign_id)
        if c:
            campaign = {"id": c.id, "name": c.name, "confidence": c.confidence,
                        "first_seen": c.first_seen.isoformat(), "last_seen": c.last_seen.isoformat()}
    reviews = db.query(AnalystReview).filter(AnalystReview.analysis_id == analysis.id) \
        .order_by(AnalystReview.created_at.desc()).all()
    return {
        "id": analysis.id,
        "analysis_type": analysis.analysis_type,
        "submitted_content": analysis.submitted_content,
        "result_category": analysis.result_category,
        "risk_category": analysis.risk_category,
        "model_confidence": analysis.model_confidence,
        "uncertainty": analysis.uncertainty,
        "evidence_summary": analysis.evidence_summary,
        "reasons": analysis.reasons,
        "recommendations": analysis.recommendations,
        "reviewer_status": analysis.reviewer_status,
        "organization_id": analysis.organization_id,
        "campaign": campaign,
        "reviews": [{"status": r.status, "notes": r.notes,
                     "verified_label": r.verified_label, "evidence": r.evidence,
                     "reviewer_id": r.reviewer_id,
                     "created_at": r.created_at.isoformat()}
                    for r in reviews],
        "created_at": analysis.created_at.isoformat(),
        "indicators": [{"type": i.indicator_type, "value": i.value} for i in indicators],
        "evidence_records": [{
            "id": e.evidence_id,
            "type": e.evidence_type,
            "evidence": e.evidence,
            "strength": e.strength,
            "source": e.source,
            "collected_at": (e.collected_at or e.created_at).isoformat(),
            "verification_status": e.verification_status,
            "freshness_status": e.freshness_status,
            "related_incident_id": analysis.id,
            "related_campaign_id": e.related_campaign_id or analysis.campaign_id,
            "origin": e.origin,
        } for e in evidence],
        "feed_matches": [{
            "id": f.evidence_id,
            "source": f.source,
            "status": f.match_status,
            "indicator": f.indicator,
            "details": f.verification_info,
            "collected_at": f.lookup_timestamp.isoformat(),
            "verification_status": f.match_status.lower().replace(" ", "_"),
            "freshness_status": f.freshness_status,
            "related_incident_id": analysis.id,
            "related_campaign_id": analysis.campaign_id,
            "origin": f.origin,
        } for f in feed],
    }


@app.post("/api/analyze")
@app.post("/api/v1/url-analysis")
@limiter.limit("30/minute")
def analyze(payload: AnalysisRequest, request: Request, db: Session = Depends(get_db),
            user: User = Depends(get_current_user)):
    if request.url.path == "/api/v1/url-analysis":
        payload.analysis_type = "url"
    content = payload.content.strip()
    if not content:
        raise HTTPException(status_code=422, detail="Submitted content cannot be empty")

    indicators = extract_indicators(content)
    feed_matches = []
    if payload.analysis_type in ("url", "combined") and indicators["urls"]:
        for url in indicators["urls"]:
            feed_matches.extend(lookup_indicator(url))

    module_results = []
    if payload.analysis_type in ("url", "combined"):
        for url in indicators["urls"]:
            relevant = [f for f in feed_matches if f["indicator"] == url]
            module_results.append(analyze_url(url, relevant))
        if not indicators["urls"]:
            module_results.append(analyze_url(content, feed_matches))
    if payload.analysis_type in ("message", "combined"):
        module_results.append(analyze_message(content))
    if payload.analysis_type in ("brand", "combined"):
        trusted_brands = db.query(Brand).all()
        module_results.append(analyze_brand(content, [
            {"name": b.name, "official_domains": b.official_domains}
            for b in trusted_brands
        ]))
    if not module_results:
        raise HTTPException(status_code=422, detail="Nothing could be analysed from the submission")

    # Pre-compute campaign confidence against existing data
    existing = [serialize_analysis(a, db) for a in
                db.query(Analysis).filter(
                    Analysis.organization_id == user.organization_id
                ).order_by(Analysis.created_at.desc()).limit(100).all()]
    edges, _ = build_relationships(
        existing + [{"id": 0, "indicators": indicators and [
            {"type": t[:-1], "value": v} for t, vals in indicators.items() for v in vals],
            "submitted_content": content, "created_at": ""}])
    campaign_confidence = max(
        [e["confidence"] for e in edges
         if 0 in (int(e["source"].split("-")[1]), int(e["target"].split("-")[1]))] or [0])

    risk = assess_risk(module_results, feed_matches, campaign_confidence)

    recommendations = RECOMMENDATIONS[risk["result_category"]]
    analysis = Analysis(
        analysis_type=payload.analysis_type,
        submitted_content=content[:20000],
        result_category=risk["result_category"],
        risk_category=risk["risk_category"],
        model_confidence=risk["confidence"],
        uncertainty=risk["uncertainty"],
        evidence_summary=" | ".join(dict.fromkeys(
            ev for r in module_results for ev in r.get("evidence", [])))[:4000],
        reasons=" | ".join(dict.fromkeys(risk["reasons"]))[:4000],
        recommendations=" | ".join(recommendations),
        organization_id=user.organization_id,
    )
    db.add(analysis)
    db.flush()

    for kind, values in indicators.items():
        kind_name = {"urls": "url", "domains": "domain", "phones": "phone"}.get(kind, "email")
        for value in values:
            db.add(ExtractedIndicator(analysis_id=analysis.id, indicator_type=kind_name,
                                      value=value, source="submission"))
    for r in module_results:
        for evidence in r.get("evidence", []):
            db.add(EvidenceRecord(analysis_id=analysis.id, evidence_type=r["module"],
                                   evidence=evidence, strength="moderate",
                                   source="SCAMNEX analysis engine",
                                   provenance=f"{r['module']} module",
                                   evidence_id=f"EV-{uuid.uuid4().hex}",
                                   verification_status="unverified",
                                   freshness_status="current",
                                   origin="model"))
    metadata = payload.evidence_metadata or {}
    source_kind = metadata.get("kind")
    if source_kind in ("qr_image", "screenshot"):
        filename = str(metadata.get("filename", "uploaded image"))[:180]
        db.add(EvidenceRecord(
            analysis_id=analysis.id,
            evidence_type=source_kind,
            evidence=f"Locally processed image submission: {filename}",
            strength="weak",
            source="User-submitted image",
            provenance="Image was processed in the user's browser; image bytes were not uploaded.",
            evidence_id=f"EV-{uuid.uuid4().hex}",
            verification_status="unverified",
            freshness_status="current",
            origin="submission",
        ))
    for feed in feed_matches:
        evidence_id = f"EV-{uuid.uuid4().hex}"
        db.add(ThreatFeedMatch(analysis_id=analysis.id, source=feed["source"],
                               indicator=feed.get("indicator", ""),
                               match_status=feed["status"],
                               verification_info=feed["details"],
                               evidence_id=evidence_id,
                               freshness_status="current" if feed["status"] != "Unavailable" else "unknown",
                               origin="external_feed"))
        db.add(EvidenceRecord(
            analysis_id=analysis.id,
            evidence_type="threat_feed",
            evidence=f"{feed['source']}: {feed['status']} - {feed['details']}",
            strength="strong" if feed["status"] == "Known malicious" else "weak",
            source=feed["source"],
            provenance="External threat-intelligence connector response",
            evidence_id=evidence_id,
            verification_status=feed["status"].lower().replace(" ", "_"),
            freshness_status="current" if feed["status"] != "Unavailable" else "unknown",
            origin="external_feed",
        ))
    if payload.analysis_type in ("url", "combined") and indicators["urls"]:
        for url in indicators["urls"]:
            hosts = extract_indicators(url)["domains"]
            db.add(URLRecord(analysis_id=analysis.id, url=url,
                             hostname=hosts[0] if hosts else "",
                             is_https=url.lower().startswith("https://")))
    if payload.analysis_type in ("message", "combined"):
        db.add(Message(analysis_id=analysis.id, original_text=content))
    db.commit()
    db.refresh(analysis)

    # Campaign correlation over the whole incident set
    all_analyses = [serialize_analysis(a, db) for a in
                    db.query(Analysis).filter(
                        Analysis.organization_id == user.organization_id
                    ).order_by(Analysis.created_at.asc()).limit(300).all()]
    campaigns = assign_campaigns(all_analyses, db, Campaign, CampaignRelationship, Analysis)
    db.refresh(analysis)
    if analysis.campaign_id:
        db.query(EvidenceRecord).filter(
            EvidenceRecord.analysis_id == analysis.id
        ).update({"related_campaign_id": analysis.campaign_id},
                 synchronize_session=False)
        db.commit()
        db.refresh(analysis)
    result = serialize_analysis(analysis, db)
    result["modules"] = module_results
    result["campaign_correlation"] = campaigns
    audit(db, user, "analysis.created", "analysis", analysis.id,
          f"analysis_type={payload.analysis_type}")
    db.commit()
    return result


@app.get("/api/ml/status")
def ml_model_status():
    from app.ml import text_model
    ok = text_model.train()
    return {"configured": ok, "error": text_model._state["error"],
            "classes": text_model._state["classes"]}


@app.get("/api/dashboard")
def dashboard(db: Session = Depends(get_db),
              user: User = Depends(get_current_user)):
    analyses = db.query(Analysis).filter(
        Analysis.organization_id == user.organization_id
    ).order_by(Analysis.created_at.desc()).all()
    counts = {}
    for category in ("Suspicious", "Known malicious", "Likely legitimate", "Insufficient evidence"):
        counts[category] = sum(a.result_category == category for a in analyses)
    campaign_rows = db.query(Campaign).filter(
        Campaign.organization_id == user.organization_id).all()
    timeline = {}
    for c in campaign_rows:
        timeline[c.first_seen.strftime("%Y-%m-%d")] = timeline.get(c.first_seen.strftime("%Y-%m-%d"), 0) + 1
    feed = db.query(ThreatFeedMatch).join(
        Analysis, Analysis.id == ThreatFeedMatch.analysis_id
    ).filter(Analysis.organization_id == user.organization_id).order_by(
        ThreatFeedMatch.lookup_timestamp.desc()).limit(8).all()
    return {
        "total": len(analyses),
        "known_malicious": counts["Known malicious"],
        "suspicious": counts["Suspicious"],
        "campaigns": len(campaign_rows),
        "awaiting_review": sum(a.reviewer_status == "pending" for a in analyses),
        "recent": [serialize_analysis(a, db) for a in analyses[:8]],
        "threat_distribution": [{"name": k, "value": v} for k, v in counts.items()],
        "campaign_activity": [{"date": d, "campaigns": v} for d, v in sorted(timeline.items())],
        "feed_matches": [{"source": f.source, "indicator": f.indicator, "status": f.match_status,
                          "details": f.verification_info,
                          "timestamp": f.lookup_timestamp.isoformat()} for f in feed],
    }


@app.get("/api/analyses")
def list_analyses(q: str = "", status: str = "", category: str = "",
                  db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    query = db.query(Analysis).filter(Analysis.organization_id == user.organization_id)
    if q:
        query = query.filter(or_(Analysis.submitted_content.contains(q),
                                 Analysis.result_category.contains(q)))
    if status:
        query = query.filter(Analysis.reviewer_status == status)
    if category:
        query = query.filter(Analysis.result_category == category)
    rows = query.order_by(Analysis.created_at.desc()).limit(200).all()
    return [serialize_analysis(a, db) for a in rows]


@app.get("/api/analyses/{analysis_id}")
def get_analysis(analysis_id: int, db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    analysis = db.query(Analysis).filter(
        Analysis.id == analysis_id,
        Analysis.organization_id == user.organization_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    result = serialize_analysis(analysis, db)
    audit(db, user, "analysis.viewed", "analysis", analysis_id)
    db.commit()
    return result


@app.patch("/api/analyses/{analysis_id}/review")
def review_analysis(analysis_id: int, payload: AnalystReviewRequest, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    status = payload.status
    expected_status = "escalated" if payload.verified_label == "inconclusive" else "approved"
    if payload.verified_label and status != expected_status:
        raise HTTPException(status_code=422, detail="Review status does not match the verified label")
    analysis = db.query(Analysis).filter(
        Analysis.id == analysis_id,
        Analysis.organization_id == user.organization_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    analysis.reviewer_status = status
    db.add(AnalystReview(
        analysis_id=analysis_id,
        reviewer_id=user.id,
        status=status,
        verified_label=payload.verified_label,
        notes=payload.notes,
        evidence=payload.evidence,
    ))
    if payload.evidence.strip():
        db.add(EvidenceRecord(
            analysis_id=analysis_id,
            evidence_type="analyst_review",
            evidence=payload.evidence.strip()[:4000],
            strength="moderate",
            source=f"Analyst {user.id}",
            provenance=f"Analyst review label: {payload.verified_label or status}",
            evidence_id=f"EV-{uuid.uuid4().hex}",
            verification_status=payload.verified_label or "unverified",
            freshness_status="current",
            origin="analyst",
            related_campaign_id=analysis.campaign_id,
        ))
    audit(db, user, "analysis.reviewed", "analysis", analysis_id,
          f"status={status}; verified_label={payload.verified_label or 'none'}")
    db.commit()
    return serialize_analysis(analysis, db)


@app.get("/api/campaigns")
def campaigns(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = db.query(Campaign).filter(
        Campaign.organization_id == user.organization_id
    ).order_by(Campaign.last_seen.desc()).all()
    result = []
    for c in rows:
        relationships = db.query(CampaignRelationship).filter(CampaignRelationship.campaign_id == c.id).all()
        related_ids = sorted({r.analysis_id for r in relationships})
        evidence = list(dict.fromkeys(r.evidence for r in relationships))[:8]
        result.append({"id": c.id, "name": c.name, "description": c.description,
                       "confidence": c.confidence, "first_seen": c.first_seen.isoformat(),
                       "last_seen": c.last_seen.isoformat(), "analysis_ids": related_ids,
                       "evidence": evidence})
    return result


@app.get("/api/campaigns/{campaign_id}")
def campaign_detail(campaign_id: int, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    campaign = db.query(Campaign).filter(
        Campaign.id == campaign_id,
        Campaign.organization_id == user.organization_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
    relationships = db.query(CampaignRelationship).filter(
        CampaignRelationship.campaign_id == campaign_id).all()
    analyses = [serialize_analysis(db.query(Analysis).get(r.analysis_id), db)
                for r in relationships if db.query(Analysis).get(r.analysis_id)]
    result = {"id": campaign.id, "name": campaign.name, "description": campaign.description,
            "confidence": campaign.confidence, "first_seen": campaign.first_seen.isoformat(),
            "last_seen": campaign.last_seen.isoformat(),
            "evidence": list(dict.fromkeys(r.evidence for r in relationships)),
            "analyses": analyses}
    audit(db, user, "campaign.investigated", "campaign", campaign_id)
    db.commit()
    return result


@app.get("/api/timeline")
def timeline(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Temporal campaign intelligence: indicator first/last seen over time."""
    rows = db.query(ExtractedIndicator, Analysis.created_at).join(
        Analysis, Analysis.id == ExtractedIndicator.analysis_id
    ).filter(
        Analysis.organization_id == user.organization_id,
        ExtractedIndicator.indicator_type == "domain"
    ).order_by(Analysis.created_at).all()
    seen = {}
    for indicator, created_at in rows:
        key = indicator.value.lower()
        if key not in seen:
            seen[key] = [created_at, created_at]
        else:
            seen[key][1] = created_at
    series = {}
    for first_seen, _ in seen.values():
        day = first_seen.strftime("%Y-%m-%d")
        series.setdefault(day, {"date": day, "new_domains": 0, "active_domains": 0})
        series[day]["new_domains"] += 1
    for _, last_seen in seen.values():
        day = last_seen.strftime("%Y-%m-%d")
        series.setdefault(day, {"date": day, "new_domains": 0, "active_domains": 0})
        series[day]["active_domains"] += 1
    return sorted(series.values(), key=lambda x: x["date"])


@app.get("/api/graph")
def graph(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    analyses = db.query(Analysis).filter(
        Analysis.organization_id == user.organization_id
    ).order_by(Analysis.created_at.desc()).limit(80).all()
    serialized = [serialize_analysis(a, db) for a in analyses]
    edges, _ = build_relationships(serialized)
    nodes, edge_elements, seen = [], [], set()
    for campaign in db.query(Campaign).filter(
            Campaign.organization_id == user.organization_id).all():
        node_id = f"campaign-{campaign.id}"
        if node_id in seen:
            continue
        seen.add(node_id)
        nodes.append({"data": {"id": node_id, "label": campaign.name, "type": "Campaign",
                               "confidence": campaign.confidence}})
        for rid in {r.analysis_id for r in db.query(CampaignRelationship)
                .filter(CampaignRelationship.campaign_id == campaign.id).all()}:
            edge_elements.append({"data": {"source": node_id, "target": f"analysis-{rid}",
                                           "label": "Related campaign", "confidence": campaign.confidence}})
    for a in serialized:
        node_id = f"analysis-{a['id']}"
        if node_id in seen:
            continue
        seen.add(node_id)
        nodes.append({"data": {"id": node_id, "label": f"Incident {a['id']}",
                               "type": "Message", "analysisId": a["id"]}})
        for indicator in a.get("indicators", []):
            ind_node = f"{indicator['type']}-{indicator['value'].lower()}"
            if ind_node not in seen:
                seen.add(ind_node)
                nodes.append({"data": {"id": ind_node, "label": indicator["value"],
                                       "type": indicator["type"].title()}})
            edge_elements.append({"data": {"source": node_id, "target": ind_node,
                                           "label": f"Contains {indicator['type']}",
                                           "confidence": 1.0}})
    for e in edges:
        edge_elements.append({"data": {"source": e["source"], "target": e["target"],
                                       "label": f"{e['label']} ({e['confidence']:.2f})",
                                       "confidence": e["confidence"]}})
    return {"elements": nodes + edge_elements}


@app.get("/api/brands")
def brands(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return [{"id": b.id, "name": b.name, "official_domains": b.official_domains,
             "category": b.category} for b in db.query(Brand).all()]


def normalized_brand_domains(domains):
    normalized = sorted({domain.strip().lower().rstrip(".")
                         for domain in domains if domain.strip()})
    pattern = r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
    if not normalized or any(not re.fullmatch(pattern, domain) for domain in normalized):
        raise HTTPException(status_code=422, detail="Provide valid DNS domain names")
    return normalized


@app.post("/api/brands")
def add_brand_reference(payload: BrandReferenceRequest,
                        db: Session = Depends(get_db),
                        user: User = Depends(require_org_admin)):
    domains = normalized_brand_domains(payload.official_domains)
    existing = db.query(Brand).filter(
        Brand.name.ilike(payload.name.strip())).first()
    if existing:
        raise HTTPException(status_code=409, detail="A brand reference with this name already exists")
    brand = Brand(name=payload.name.strip(), official_domains=",".join(domains),
                  category=payload.category.strip() or "general")
    db.add(brand)
    audit(db, user, "brand_reference.created", "brand", payload.name.strip())
    db.commit()
    db.refresh(brand)
    return {"id": brand.id, "name": brand.name,
            "official_domains": brand.official_domains, "category": brand.category}


@app.put("/api/brands/{brand_id}")
def update_brand_reference(brand_id: int, payload: BrandReferenceRequest,
                           db: Session = Depends(get_db),
                           user: User = Depends(require_org_admin)):
    brand = db.query(Brand).filter(Brand.id == brand_id).first()
    if not brand:
        raise HTTPException(status_code=404, detail="Brand reference not found")
    duplicate = db.query(Brand).filter(
        Brand.name.ilike(payload.name.strip()), Brand.id != brand_id).first()
    if duplicate:
        raise HTTPException(status_code=409, detail="A brand reference with this name already exists")
    brand.name = payload.name.strip()
    brand.official_domains = ",".join(normalized_brand_domains(payload.official_domains))
    brand.category = payload.category.strip() or "general"
    audit(db, user, "brand_reference.updated", "brand", brand_id)
    db.commit()
    return {"id": brand.id, "name": brand.name,
            "official_domains": brand.official_domains, "category": brand.category}


@app.get("/api/reports/{analysis_id}.pdf")
def report(analysis_id: int, db: Session = Depends(get_db),
           user: User = Depends(get_current_user)):
    analysis = db.query(Analysis).filter(
        Analysis.id == analysis_id,
        Analysis.organization_id == user.organization_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    indicators = db.query(ExtractedIndicator).filter(ExtractedIndicator.analysis_id == analysis_id).all()
    feed = db.query(ThreatFeedMatch).filter(ThreatFeedMatch.analysis_id == analysis_id).all()
    evidence = db.query(EvidenceRecord).filter(
        EvidenceRecord.analysis_id == analysis_id).order_by(
            EvidenceRecord.collected_at.asc()).all()
    campaigns = []
    if analysis.campaign_id:
        c = db.query(Campaign).get(analysis.campaign_id)
        rels = db.query(CampaignRelationship).filter(
            CampaignRelationship.campaign_id == analysis.campaign_id).all()
        campaigns.append({"name": c.name, "confidence": c.confidence,
                          "evidence": " | ".join(r.evidence for r in rels)[:300]})
    content = build_report(analysis, indicators, feed, campaigns, evidence)
    db.add(GeneratedReport(analysis_id=analysis_id,
                           title=f"SCAMNEX Investigation {analysis_id}",
                           file_path="generated-in-response"))
    audit(db, user, "analysis.report_generated", "analysis", analysis_id)
    db.commit()
    return Response(content=content, media_type="application/pdf",
                    headers={"Content-Disposition":
                             f"attachment; filename=scamnex-investigation-{analysis_id}.pdf"})


@app.get("/api/settings")
def settings_info(user: User = Depends(get_current_user)):
    from app.ml import text_model
    return {
        "ml_configured": text_model.train(),
        "ml_error": text_model._state["error"],
        "feeds": [
            {"name": "URLhaus", "configured": bool(os.getenv("URLHAUS_API_URL", "https://urlhaus-api.abuse.ch/v1"))},
            {"name": "PhishTank", "configured": bool(os.getenv("PHISHTANK_API_KEY"))},
        ],
        "url_inspection": {
            "enabled": False,
            "status": "disabled",
            "reason": "Inspection requires independently verified network isolation, redirect controls, and domain allow/deny policies.",
        },
        "model_retraining": {
            "automatic": False,
            "verified_labels_only": True,
            "requires_dataset_validation_and_approval": True,
        },
        "user": {"id": user.id, "name": user.name, "email": user.email, "role": user.role},
    }


@app.get("/api/safe-url-inspection/status")
def safe_url_inspection_status(user: User = Depends(get_current_user)):
    return {"enabled": False, "status": "disabled", "reason": DISABLED_REASON}


@app.post("/api/safe-url-inspection")
def inspect_url_disabled(payload: SafeUrlInspectionRequest,
                         user: User = Depends(get_current_user)):
    allowed, reason = validate_inspection_target(payload.url)
    if not allowed:
        raise HTTPException(status_code=422, detail=reason)
    raise HTTPException(
        status_code=503,
        detail={"enabled": False, "reason": DISABLED_REASON})


@app.get("/api/temporal/drift")
def temporal_drift(db: Session = Depends(get_db),
                   user: User = Depends(get_current_user)):
    analyses = db.query(Analysis).filter(
        Analysis.organization_id == user.organization_id
    ).order_by(Analysis.created_at.desc()).limit(5000).all()
    result = summarize_drift(analyses)
    evaluations = db.query(ModelEvaluation).filter(
        ModelEvaluation.organization_id == user.organization_id
    ).order_by(ModelEvaluation.created_at.desc()).limit(100).all()
    result["model_performance"] = summarize_model_performance(evaluations)
    return result


@app.post("/api/research/evaluations")
@limiter.limit("5/minute")
def create_model_evaluation(payload: EvaluationRequest,
                            request: Request,
                            db: Session = Depends(get_db),
                            user: User = Depends(require_org_admin)):
    model_version = payload.model_version.strip()
    if not model_version:
        raise HTTPException(status_code=422, detail="A model/version identifier is required")
    try:
        metrics = evaluate_examples(payload.examples, payload.positive_label)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    datasets = sorted({row.dataset for row in payload.examples})
    record = ModelEvaluation(
        organization_id=user.organization_id,
        evaluator_id=user.id,
        model_version=model_version,
        sample_count=len(payload.examples),
        dataset_names=json.dumps(datasets),
        metrics=json.dumps(metrics),
    )
    db.add(record)
    db.flush()
    audit(db, user, "model.evaluation_created", "model_evaluation", record.id,
          f"sample_count={len(payload.examples)}")
    db.commit()
    return {
        "id": record.id,
        "model_version": record.model_version,
        "sample_count": record.sample_count,
        "datasets": datasets,
        "metrics": metrics,
        "created_at": record.created_at.isoformat(),
    }


@app.get("/api/research/evaluations")
def list_model_evaluations(db: Session = Depends(get_db),
                           user: User = Depends(require_org_admin)):
    rows = db.query(ModelEvaluation).filter(
        ModelEvaluation.organization_id == user.organization_id
    ).order_by(ModelEvaluation.created_at.desc()).limit(100).all()
    return [{
        "id": row.id,
        "model_version": row.model_version,
        "sample_count": row.sample_count,
        "datasets": json.loads(row.dataset_names),
        "metrics": json.loads(row.metrics),
        "created_at": row.created_at.isoformat(),
    } for row in rows]
