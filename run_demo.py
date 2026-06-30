"""
FraudShield AI: Demo Runner

Runs a quick end-to-end CLI demo without needing a running server.
Shows all three working agents in sequence.
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agents.orchestrator import FraudShieldOrchestrator
import json

RESET = "\033[0m"
BOLD  = "\033[1m"
RED   = "\033[91m"
GREEN = "\033[92m"
CYAN  = "\033[96m"
AMBER = "\033[93m"
GRAY  = "\033[90m"

def banner():
    print(f"""
{CYAN}{BOLD}╔══════════════════════════════════════════════════════╗
║          FraudShield AI: Demo Runner               ║
║   ET AI Hackathon 2026 | Team nigamgauri24           ║
╚══════════════════════════════════════════════════════╝{RESET}
""")

def section(title):
    print(f"\n{BOLD}{CYAN}{'─'*54}{RESET}")
    print(f"{BOLD}{CYAN}{title}{RESET}")
    print(f"{CYAN}{'─'*54}{RESET}")

def run_demo():
    banner()
    orchestrator = FraudShieldOrchestrator(use_llm=False)

    test_cases = [
        {
            "label": "Classic digital arrest scam (known bad number)",
            "transcript": """
                Hello sir, I am Sub-Inspector Ajay Sharma from Central Bureau of Investigation.
                Case number 847291 has been filed against your Aadhaar for money laundering activity.
                You are under digital arrest. Do not inform family or call anyone else.
                To clear this case you must transfer Rs 1.5 lakh to a government safe account.
                Stay on this video call or we will send officers to your house immediately.
            """,
            "phone": "+91-11-9876",
            "language": "hi",
        },
        {
            "label": "Normal call, should be CLEAR",
            "transcript": """
                Hi, this is Priya calling from Axis Bank customer service.
                We noticed your FD is due for renewal next month.
                Would you like to discuss renewal options? I can call back at a convenient time.
            """,
            "phone": "+91-80-1234",
            "language": "en",
        },
        {
            "label": "Ambiguous investment fraud attempt",
            "transcript": """
                Sir this is regarding a SEBI notice. Your demat account shows irregular transactions.
                To avoid penalty you need to verify your account immediately by depositing 50,000
                to our verification account. This is time sensitive.
            """,
            "phone": "+91-22-9988",
            "language": "mr",
        },
    ]

    for i, case in enumerate(test_cases, 1):
        section(f"Case {i}: {case['label']}")
        result = orchestrator.analyse_call(
            transcript=case["transcript"],
            phone_number=case["phone"],
            preferred_language=case["language"],
            victim_id=f"demo_victim_{i}"
        )

        color = RED if result.action_taken in ("BLOCKED", "ALERT_SENT") else \
                AMBER if result.action_taken == "FLAGGED_FOR_REVIEW" else GREEN

        print(f"  Action:         {color}{BOLD}{result.action_taken}{RESET}")
        print(f"  Composite risk: {color}{result.composite_risk_score:.1%}{RESET}")
        if result.scam_detection:
            print(f"  NLP confidence: {result.scam_detection.confidence:.1%}")
            print(f"  Scam type:      {result.scam_detection.scam_type or 'none'}")
            print(f"  Latency:        {result.total_latency_ms:.0f}ms")

        if result.graph_context and result.graph_context.get("found"):
            gc = result.graph_context
            print(f"  Graph context:  {gc.get('victim_count', 0)} victims linked | "
                  f"known campaign: {gc.get('is_known_campaign', False)}")

        if result.scam_detection and result.scam_detection.advisory_text:
            adv = result.scam_detection.advisory_text.get(case["language"]) or \
                  result.scam_detection.advisory_text.get("en", "")
            if adv:
                print(f"\n  {BOLD}Advisory ({case['language']}){RESET}")
                # wrap to 60 chars
                words = adv.split()
                line, lines = "", []
                for w in words:
                    if len(line) + len(w) > 60:
                        lines.append(line)
                        line = w
                    else:
                        line = (line + " " + w).strip()
                if line:
                    lines.append(line)
                for l in lines:
                    print(f"  {GRAY}{l}{RESET}")

    # Graph clusters
    section("Active Fraud Campaign Clusters")
    clusters = orchestrator.graph.get_high_risk_clusters(min_victims=2)
    if clusters:
        for c in clusters:
            risk_color = RED if c.risk_level == "CRITICAL" else AMBER if c.risk_level == "HIGH" else CYAN
            print(f"  {risk_color}[{c.risk_level}]{RESET} Cluster {c.cluster_id}: "
                  f"{c.victim_count} victims, {len(c.mule_accounts)} mule accounts, "
                  f"Rs {c.total_reported_loss_inr:,.0f} total loss")
    else:
        print("  No multi-victim clusters detected.")

    print(f"\n{GREEN}{BOLD}Demo complete.{RESET}")
    print(f"{GRAY}Start the API server with: uvicorn api.main:app --reload --port 8000{RESET}")
    print(f"{GRAY}API docs at: http://localhost:8000/docs{RESET}\n")


if __name__ == "__main__":
    run_demo()
