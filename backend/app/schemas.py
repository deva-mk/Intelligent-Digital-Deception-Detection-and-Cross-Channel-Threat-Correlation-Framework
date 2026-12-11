from pydantic import BaseModel, Field
from typing import Optional


class UserCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: str = Field(max_length=255)
    password: str = Field(min_length=8, max_length=128)
    organization_name: Optional[str] = Field(default=None, min_length=2, max_length=180)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=128)


class AnalysisRequest(BaseModel):
    content: str = Field(min_length=3, max_length=10000)
    analysis_type: str = Field(default="combined", pattern="^(url|message|brand|combined)$")
    evidence_metadata: dict = Field(default_factory=dict)


class AnalystReviewRequest(BaseModel):
    status: str = Field(default="approved", pattern="^(pending|approved|rejected|escalated)$")
    verified_label: Optional[str] = Field(
        default=None, pattern="^(confirmed_malicious|confirmed_legitimate|inconclusive)$")
    notes: str = Field(default="", max_length=2000)
    evidence: str = Field(default="", max_length=4000)


class OrganizationInvitationRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)


class OrganizationInvitationAcceptRequest(BaseModel):
    token: str = Field(min_length=20, max_length=200)


class BrandReferenceRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    official_domains: list[str] = Field(min_length=1, max_length=20)
    category: str = Field(default="general", max_length=60)


class SafeUrlInspectionRequest(BaseModel):
    url: str = Field(min_length=8, max_length=4096)


class EvaluationExample(BaseModel):
    sample_id: str = Field(pattern="^[a-fA-F0-9]{64}$")
    domain: str = Field(min_length=1, max_length=255)
    dataset: str = Field(min_length=1, max_length=120)
    split: str = Field(pattern="^(train|validation|test)$")
    timestamp: str = Field(min_length=10, max_length=40)
    language_group: str = Field(min_length=1, max_length=80)
    actual: str = Field(min_length=1, max_length=80)
    predicted: str = Field(min_length=1, max_length=80)
    positive_probability: float = Field(ge=0, le=1)
    actual_campaign: Optional[str] = Field(default=None, max_length=160)
    predicted_campaign: Optional[str] = Field(default=None, max_length=160)


class EvaluationRequest(BaseModel):
    positive_label: str = Field(min_length=1, max_length=80)
    model_version: str = Field(min_length=1, max_length=80)
    examples: list[EvaluationExample] = Field(min_length=10, max_length=10000)
