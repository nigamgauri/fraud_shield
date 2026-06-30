"""
FraudShield AI: API Request/Response Models
"""

from pydantic import BaseModel, Field
from typing import Optional


class CallAnalysisRequest(BaseModel):
    transcript: str = Field(..., description="The call transcript to analyse", min_length=10)
    phone_number: Optional[str] = Field(None, description="Caller phone number for graph lookup")
    language: str = Field("en", description="Preferred language for advisory (ISO code)")
    victim_id: Optional[str] = Field(None, description="Anonymised victim identifier")

    class Config:
        json_schema_extra = {
            "example": {
                "transcript": "This is Officer Verma from CBI. You are under digital arrest for money laundering. Do not contact anyone. Transfer Rs 1 lakh immediately.",
                "phone_number": "+91-11-9876",
                "language": "hi",
                "victim_id": "victim_abc123"
            }
        }


class CallAnalysisResponse(BaseModel):
    request_id: str
    is_fraud: bool
    composite_risk_score: float
    action: str
    scam_type: Optional[str]
    confidence: float
    advisory_en: str
    advisory_local: str
    graph_victim_count: int
    graph_is_known_campaign: bool
    evidence_package: dict
    latency_ms: float


class PhoneQueryRequest(BaseModel):
    phone_number: str


class PhoneQueryResponse(BaseModel):
    found: bool
    phone_number: str
    composite_risk_score: float = 0.0
    victim_count: int = 0
    is_known_campaign: bool = False
    mule_accounts: list = []
    total_reported_loss_inr: float = 0.0
    neighbourhood_size: int = 0


class ClusterListResponse(BaseModel):
    total_clusters: int
    clusters: list[dict]
