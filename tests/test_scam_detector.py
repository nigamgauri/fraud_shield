"""
FraudShield AI: Tests for Scam Call Detector
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.scam_call_detector import ScamCallDetector


def get_detector():
    return ScamCallDetector(use_llm=False)


# ── Positive cases (should detect) ───────────────────────────────────────────

def test_classic_digital_arrest_scam():
    d = get_detector()
    transcript = """
    I am Inspector Rajesh from CBI. Case registered against your Aadhaar for money laundering.
    You are under digital arrest. Do not contact family. Transfer Rs 2 lakh immediately to safe account.
    """
    r = d.analyse(transcript)
    assert r.is_scam is True
    assert r.confidence >= 0.70
    assert r.scam_type is not None


def test_ed_impersonation():
    d = get_detector()
    transcript = """
    This is Deputy Director from Enforcement Directorate. Warrant issued against your accounts.
    Stay on this call. Transfer funds to RBI verified account to avoid arrest.
    """
    r = d.analyse(transcript)
    assert r.is_scam is True
    assert len(r.matched_patterns) > 0


def test_advisory_provided_when_scam():
    d = get_detector()
    transcript = "CBI officer here. You are arrested for money laundering. Transfer Rs 1 lakh now."
    r = d.analyse(transcript, preferred_language="hi")
    assert "en" in r.advisory_text
    assert "hi" in r.advisory_text
    assert "1930" in r.advisory_text["en"]


# ── Negative cases (should not detect) ───────────────────────────────────────

def test_legitimate_bank_call():
    d = get_detector()
    transcript = "Hi, this is Priya from Axis Bank customer service. Your FD matures next month. Would you like to renew it?"
    r = d.analyse(transcript)
    assert r.is_scam is False
    assert r.advisory_text == {}


def test_short_transcript_returns_clean():
    d = get_detector()
    r = d.analyse("Hello?")
    assert r.is_scam is False
    assert r.confidence == 0.0


def test_empty_transcript():
    d = get_detector()
    r = d.analyse("")
    assert r.is_scam is False


# ── Latency ───────────────────────────────────────────────────────────────────

def test_latency_under_500ms():
    d = get_detector()
    transcript = """
    ED officer speaking. Your account flagged for illegal transactions. 
    Stay on call and transfer money to avoid arrest.
    """
    r = d.analyse(transcript)
    assert r.latency_ms < 500, f"Latency {r.latency_ms}ms exceeds 500ms threshold"


if __name__ == "__main__":
    tests = [
        test_classic_digital_arrest_scam,
        test_ed_impersonation,
        test_advisory_provided_when_scam,
        test_legitimate_bank_call,
        test_short_transcript_returns_clean,
        test_empty_transcript,
        test_latency_under_500ms,
    ]
    passed = 0
    for t in tests:
        try:
            t()
            print(f"  PASS  {t.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"  FAIL  {t.__name__}: {e}")
        except Exception as e:
            print(f"  ERROR {t.__name__}: {e}")
    print(f"\n{passed}/{len(tests)} tests passed")
