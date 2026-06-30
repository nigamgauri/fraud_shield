"""
FraudShield AI: FastAPI Application

Main API entrypoint exposing all four agents as REST endpoints.
Run with: uvicorn api.main:app --reload --port 8000
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
import os, sys, json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from api.models import (
    CallAnalysisRequest, CallAnalysisResponse,
    PhoneQueryRequest, PhoneQueryResponse,
    ClusterListResponse,
)
from agents.scam_call_detector import ScamCallDetector
from agents.fraud_network_mapper import get_graph
from agents.orchestrator import FraudShieldOrchestrator

# ── App setup ─────────────────────────────────────────────────────────────────

app = FastAPI(
    title="FraudShield AI",
    description="Real-time multi-agent fraud detection for India's digital economy",
    version="1.0.0",
    docs_url="/docs",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Shared instances
orchestrator = FraudShieldOrchestrator(use_llm=bool(os.environ.get("ANTHROPIC_API_KEY")))
graph = orchestrator.graph

# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def root():
    """Serve the demo UI."""
    try:
        with open("frontend/index.html") as f:
            return f.read()
    except FileNotFoundError:
        return """
        <h2>FraudShield AI: API Running</h2>
        <p>Visit <a href='/docs'>/docs</a> for the interactive API documentation.</p>
        <p>Endpoints: POST /analyse/call | GET /graph/phone/{number} | GET /graph/clusters</p>
        """


@app.post("/analyse/call", response_model=CallAnalysisResponse)
async def analyse_call(request: CallAnalysisRequest):
    """
    Analyse a call transcript for fraud patterns.

    Returns detection result, advisory in requested language,
    graph context for the phone number, and composite risk score.
    """
    if not request.transcript.strip():
        raise HTTPException(status_code=400, detail="Transcript cannot be empty")

    result = orchestrator.analyse_call(
        transcript=request.transcript,
        phone_number=request.phone_number,
        preferred_language=request.language,
        victim_id=request.victim_id,
    )

    return CallAnalysisResponse(
        request_id=result.request_id,
        is_fraud=result.scam_detection.is_scam if result.scam_detection else False,
        composite_risk_score=result.composite_risk_score,
        action=result.action_taken,
        scam_type=result.scam_detection.scam_type if result.scam_detection else None,
        confidence=result.scam_detection.confidence if result.scam_detection else 0.0,
        advisory_en=result.scam_detection.advisory_text.get("en", "") if result.scam_detection else "",
        advisory_local=result.scam_detection.advisory_text.get(request.language, "") if result.scam_detection else "",
        graph_victim_count=result.graph_context.get("victim_count", 0) if result.graph_context else 0,
        graph_is_known_campaign=result.graph_context.get("is_known_campaign", False) if result.graph_context else False,
        evidence_package=result.evidence_package,
        latency_ms=result.total_latency_ms,
    )


@app.get("/graph/phone/{phone_number}", response_model=PhoneQueryResponse)
async def query_phone(phone_number: str):
    """
    Look up a phone number in the fraud graph.

    Returns neighbourhood context: victim count, linked accounts,
    campaign membership and composite risk score.
    """
    ctx = graph.query_context(f"phone_{phone_number}")
    if not ctx.get("found"):
        return PhoneQueryResponse(found=False, phone_number=phone_number)

    return PhoneQueryResponse(
        found=True,
        phone_number=phone_number,
        composite_risk_score=ctx.get("composite_risk_score", 0.0),
        victim_count=ctx.get("victim_count", 0),
        is_known_campaign=ctx.get("is_known_campaign", False),
        mule_accounts=ctx.get("mule_accounts", []),
        total_reported_loss_inr=ctx.get("total_reported_loss_inr", 0.0),
        neighbourhood_size=ctx.get("neighbourhood_size", 0),
    )


@app.get("/graph/clusters", response_model=ClusterListResponse)
async def get_clusters():
    """
    Return all identified fraud campaign clusters with risk levels.
    Sorted by total reported loss descending.
    """
    clusters = graph.get_high_risk_clusters(min_victims=2)
    return ClusterListResponse(
        total_clusters=len(clusters),
        clusters=[{
            "cluster_id": c.cluster_id,
            "victim_count": c.victim_count,
            "node_count": c.node_count,
            "risk_level": c.risk_level,
            "total_reported_loss_inr": c.total_reported_loss_inr,
            "scammer_count": len(c.scammer_nodes),
            "mule_account_count": len(c.mule_accounts),
            "first_complaint": c.first_complaint,
            "last_complaint": c.last_complaint,
        } for c in clusters]
    )


@app.get("/health")
async def health():
    return {"status": "ok", "version": "1.0.0", "agents": ["scam_detector", "graph_mapper", "orchestrator"]}
