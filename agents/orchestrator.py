"""
FraudShield AI: Central Orchestrator

Coordinates all four agents, manages composite risk scoring,
and routes confirmed detections to the appropriate action pipelines.
"""

import json
import time
from dataclasses import dataclass, field
from typing import Optional
from agents.scam_call_detector import ScamCallDetector, ScamDetectionResult
from agents.fraud_network_mapper import get_graph


@dataclass
class OrchestratorResult:
    """Unified result from the orchestrator combining all agent outputs."""
    request_id: str
    composite_risk_score: float      # 0.0 to 1.0
    action_taken: str                # ALERT_SENT | FLAGGED_FOR_REVIEW | CLEAR | BLOCKED
    scam_detection: Optional[ScamDetectionResult] = None
    graph_context: Optional[dict] = None
    advisory_languages: list[str] = field(default_factory=list)
    evidence_package: dict = field(default_factory=dict)
    total_latency_ms: float = 0.0


class FraudShieldOrchestrator:
    """
    Central coordinator for all FraudShield agents.

    Decision logic:
    - composite_risk >= 0.92  -> BLOCKED (auto-alert to telecom + MHA)
    - composite_risk >= 0.70  -> ALERT_SENT (citizen advisory + law enforcement flag)
    - composite_risk >= 0.45  -> FLAGGED_FOR_REVIEW (human review queue)
    - composite_risk < 0.45   -> CLEAR
    """

    BLOCK_THRESHOLD   = 0.92
    ALERT_THRESHOLD   = 0.70
    REVIEW_THRESHOLD  = 0.45

    def __init__(self, use_llm: bool = True):
        self.scam_detector = ScamCallDetector(use_llm=use_llm)
        self.graph = get_graph()

    def analyse_call(self,
                     transcript: str,
                     phone_number: Optional[str] = None,
                     preferred_language: str = "en",
                     victim_id: Optional[str] = None) -> OrchestratorResult:
        """
        Main analysis pipeline for a call transcript.

        1. Run scam call detector
        2. Query fraud network graph for phone number context
        3. Compute composite risk score
        4. Determine action
        5. If confirmed fraud: add to graph and build evidence package
        """
        t0 = time.time()
        request_id = f"req_{int(t0 * 1000)}"

        # Step 1: Scam detection
        detection = self.scam_detector.analyse(transcript, preferred_language)

        # Step 2: Graph context for phone number
        graph_ctx = None
        if phone_number:
            graph_ctx = self.graph.query_context(f"phone_{phone_number}")

        # Step 3: Composite risk
        graph_risk = 0.0
        if graph_ctx and graph_ctx.get("found"):
            graph_risk = graph_ctx.get("composite_risk_score", 0.0)
            # Known campaign multiplier
            if graph_ctx.get("is_known_campaign"):
                graph_risk = min(graph_risk * 1.15, 0.99)

        composite = round(
            detection.confidence * 0.65 + graph_risk * 0.35, 3
        )

        # Step 4: Action decision
        if composite >= self.BLOCK_THRESHOLD:
            action = "BLOCKED"
        elif composite >= self.ALERT_THRESHOLD:
            action = "ALERT_SENT"
        elif composite >= self.REVIEW_THRESHOLD:
            action = "FLAGGED_FOR_REVIEW"
        else:
            action = "CLEAR"

        # Step 5: Update graph and build evidence if flagged
        if action in ("BLOCKED", "ALERT_SENT") and phone_number and victim_id:
            self.graph.add_case(phone_number=phone_number, victim_id=victim_id)

        evidence = {}
        if action != "CLEAR":
            evidence = {
                "request_id": request_id,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "composite_risk_score": composite,
                "scam_confidence": detection.confidence,
                "graph_risk_score": graph_risk,
                "scam_type": detection.scam_type,
                "matched_patterns": detection.matched_patterns,
                "phone_number": phone_number,
                "graph_context_summary": {
                    "victim_count": graph_ctx.get("victim_count", 0) if graph_ctx else 0,
                    "is_known_campaign": graph_ctx.get("is_known_campaign", False) if graph_ctx else False,
                    "total_reported_loss_inr": graph_ctx.get("total_reported_loss_inr", 0) if graph_ctx else 0,
                },
                "evidence_notes": detection.evidence_summary,
                "action_taken": action,
            }

        return OrchestratorResult(
            request_id=request_id,
            composite_risk_score=composite,
            action_taken=action,
            scam_detection=detection,
            graph_context=graph_ctx,
            advisory_languages=list(detection.advisory_text.keys()),
            evidence_package=evidence,
            total_latency_ms=round((time.time()-t0)*1000, 1)
        )


# ── Demo ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    orchestrator = FraudShieldOrchestrator(use_llm=False)

    transcript = """
    This is Sub-Inspector Rajesh Kumar from ED Delhi calling. Case has been registered 
    against your account for money laundering. You are under digital arrest. Do not 
    contact anyone. Transfer Rs 1.5 lakh to our safe account immediately to avoid 
    non-bailable warrant. Stay on this call.
    """

    result = orchestrator.analyse_call(
        transcript=transcript,
        phone_number="+91-11-9876",  # known bad number in seeded graph
        preferred_language="hi",
        victim_id="test_victim_xyz"
    )

    print(f"Action: {result.action_taken}")
    print(f"Composite risk: {result.composite_risk_score:.1%}")
    print(f"Advisory languages: {result.advisory_languages}")
    print(f"Latency: {result.total_latency_ms}ms")
    if result.evidence_package:
        print("\nEvidence package:")
        print(json.dumps(result.evidence_package, indent=2, default=str))
