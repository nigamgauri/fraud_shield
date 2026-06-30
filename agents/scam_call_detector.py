"""
FraudShield AI: Scam Call Detection Agent

Classifies call transcripts for digital arrest scam patterns using an NLP pipeline.
Falls back to keyword + pattern matching if the LLM API is unavailable.
"""

import re
import json
import time
from dataclasses import dataclass, field
from typing import Optional
import os

# ── Data classes ──────────────────────────────────────────────────────────────

@dataclass
class ScamDetectionResult:
    is_scam: bool
    confidence: float          # 0.0 to 1.0
    scam_type: Optional[str]   # e.g. "digital_arrest", "investment_fraud"
    matched_patterns: list[str]
    advisory_text: dict        # language_code -> advisory string
    evidence_summary: str
    latency_ms: float

# ── Pattern library (from MHA published advisories) ───────────────────────────

SCAM_PATTERNS = {
    "authority_impersonation": [
        r"\b(CBI|ED|Customs|Enforcement Directorate|Income Tax|TRAI|DOT|Narcotics)\b",
        r"\b(officer|inspector|commissioner|director|constable)\b",
        r"\barrested?\b.*\b(warrant|case|FIR)\b",
        r"\bdigital.{0,10}arrest\b",
    ],
    "coercion_tactics": [
        r"\b(do not|don.t).{0,20}(tell|contact|call|speak).{0,20}(family|anyone|police)\b",
        r"\byou will be.{0,20}(arrested|detained|imprisoned)\b",
        r"\b(stay on|keep this).{0,20}(call|line|video)\b",
        r"\b(money laundering|drug trafficking|illegal)\b",
    ],
    "payment_demand": [
        r"\b(transfer|send|deposit|pay).{0,30}(immediately|right now|within|rupees|crore|lakh)\b",
        r"\bsafe account\b",
        r"\bRBI.{0,15}(clearance|verified|account)\b",
        r"\b(UPI|NEFT|RTGS|wire).{0,20}(transfer|transaction)\b.*\b(immediately|urgent)\b",
    ],
    "fake_government_portal": [
        r"\b(go to|visit|open).{0,30}(gov\.in|government|official).{0,20}(portal|website|link)\b",
        r"\bcase number\b.{0,20}\d{6,}\b",
        r"\bsupreme court\b.{0,20}\border\b",
    ],
}

SCAM_TYPE_MAP = {
    "authority_impersonation": "digital_arrest",
    "coercion_tactics": "digital_arrest",
    "payment_demand": "payment_fraud",
    "fake_government_portal": "phishing",
}

ADVISORIES = {
    "en": "WARNING: This appears to be a digital arrest scam. Real government officers never "
          "demand money over a phone/video call or ask you to stay on the line. Hang up immediately "
          "and call the cybercrime helpline: 1930.",
    "hi": "चेतावनी: यह एक डिजिटल गिरफ्तारी घोटाला लगता है। असली सरकारी अधिकारी कभी भी "
          "फोन पर पैसे नहीं मांगते। तुरंत फोन काटें और 1930 पर कॉल करें।",
    "ta": "எச்சரிக்கை: இது ஒரு டிஜிட்டல் கைது மோசடி. உண்மையான அரசு அதிகாரிகள் "
          "தொலைபேசியில் பணம் கேட்க மாட்டார்கள். உடனே அழைப்பை துண்டிக்கவும், 1930 ஐ அழைக்கவும்.",
    "te": "హెచ్చరిక: ఇది డిజిటల్ అరెస్ట్ స్కామ్ అని అనిపిస్తోంది. నిజమైన ప్రభుత్వ అధికారులు "
          "ఎప్పుడూ ఫోన్ ద్వారా డబ్బు అడగరు. వెంటనే కాల్ కట్ చేసి 1930కి కాల్ చేయండి.",
    "bn": "সতর্কতা: এটি একটি ডিজিটাল গ্রেপ্তার কেলেঙ্কারি। সত্যিকারের সরকারি কর্মকর্তারা "
          "কখনো ফোনে টাকা চাইবেন না। এখনই ফোন রাখুন এবং 1930 নম্বরে কল করুন।",
    "mr": "सूचना: हे डिजिटल अटक घोटाळे असल्यासारखे वाटते। खरे सरकारी अधिकारी कधीही "
          "फोनवर पैसे मागत नाहीत। ताबडतोब फोन ठेवा आणि 1930 वर कॉल करा।",
    "gu": "ચેતવણી: આ ડિજિટલ ધરપકડ કૌભાંડ જેવું લાગે છે। સાચા સરકારી અધિકારીઓ ક્યારેય "
          "ફોન પર પૈસા માંગતા નથી. તરત ફોન કાપો અને 1930 પર કૉલ કરો.",
    "kn": "ಎಚ್ಚರಿಕೆ: ಇದು ಡಿಜಿಟಲ್ ಬಂಧನ ವಂಚನೆಯಂತೆ ತೋರುತ್ತಿದೆ. ನಿಜವಾದ ಸರ್ಕಾರಿ ಅಧಿಕಾರಿಗಳು "
          "ಫೋನ್‌ನಲ್ಲಿ ಹಣ ಕೇಳುವುದಿಲ್ಲ. ತಕ್ಷಣ ಕರೆ ಕಡಿದು 1930 ಗೆ ಕರೆ ಮಾಡಿ.",
    "ml": "മുന്നറിയിപ്പ്: ഇത് ഒരു ഡിജിറ്റൽ അറസ്റ്റ് തട്ടിപ്പ് ആണെന്ന് തോന്നുന്നു. "
          "യഥാർത്ഥ സർക്കാർ ഉദ്യോഗസ്ഥർ ഒരിക്കലും ഫോണിൽ പണം ആവശ്യപ്പെടില്ല. "
          "ഉടൻ ഫോൺ വെക്കുക, 1930 ൽ വിളിക്കുക.",
    "pa": "ਚੇਤਾਵਨੀ: ਇਹ ਡਿਜੀਟਲ ਗ੍ਰਿਫਤਾਰੀ ਘੁਟਾਲਾ ਲੱਗਦਾ ਹੈ। ਅਸਲ ਸਰਕਾਰੀ ਅਧਿਕਾਰੀ ਕਦੇ "
          "ਫੋਨ ਤੇ ਪੈਸੇ ਨਹੀਂ ਮੰਗਦੇ। ਤੁਰੰਤ ਫੋਨ ਕੱਟੋ ਅਤੇ 1930 ਤੇ ਕਾਲ ਕਰੋ।",
    "or": "ସତର୍କତା: ଏହା ଏକ ଡିଜିଟାଲ ଗିରଫ ଠଗ ଯୋଜନା ମନେ ହେଉଛି। ପ୍ରକୃତ ସରକାରୀ ଅଧିକାରୀ "
          "ଫୋନରେ ଟଙ୍କା ମାଗନ୍ତି ନାହିଁ। ତୁରନ୍ତ ଫୋନ ରଖନ୍ତୁ ଏବଂ 1930 ରେ ଫୋନ କରନ୍ତୁ।",
    "as": "সতৰ্কতা: এইটো এটা ডিজিটেল গ্ৰেপ্তাৰ প্ৰতাৰণা যেন লাগিছে। প্ৰকৃত চৰকাৰী বিষয়াই "
          "কেতিয়াও ফোনত টকা নিবিচাৰে। তৎক্ষণাৎ ফোন কাটক আৰু 1930 ত ফোন কৰক।",
}


class ScamCallDetector:
    """
    NLP-based scam call detection agent.

    Uses regex pattern matching as a fast first pass, then optionally calls
    the Claude API for deeper semantic classification.
    """

    def __init__(self, use_llm: bool = True):
        self.use_llm = use_llm
        self.patterns = SCAM_PATTERNS

    def _pattern_score(self, transcript: str) -> tuple[float, list[str], str]:
        """Fast regex pattern matching. Returns (score, matched_patterns, scam_type)."""
        text = transcript.lower()
        matched = []
        category_hits = {}

        for category, patterns in self.patterns.items():
            hits = 0
            for pattern in patterns:
                if re.search(pattern, text, re.IGNORECASE):
                    hits += 1
                    matched.append(f"{category}: /{pattern}/")
            if hits:
                category_hits[category] = hits

        if not category_hits:
            return 0.0, [], "none"

        # Weight: coercion + authority + payment is the classic triple
        base_score = min(len(category_hits) * 0.28, 0.84)
        if "coercion_tactics" in category_hits and "authority_impersonation" in category_hits:
            base_score = min(base_score + 0.15, 0.95)
        if "payment_demand" in category_hits:
            base_score = min(base_score + 0.10, 0.97)

        top_category = max(category_hits, key=lambda k: category_hits[k])
        scam_type = SCAM_TYPE_MAP.get(top_category, "unknown_fraud")
        return round(base_score, 3), matched[:5], scam_type

    def _llm_classify(self, transcript: str, pattern_confidence: float) -> tuple[float, str]:
        """
        Semantic classification via Claude API.
        Returns (confidence, explanation).
        Only called when pattern score is ambiguous (0.3 - 0.75).
        """
        try:
            import anthropic
            client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY", ""))

            prompt = f"""You are a fraud detection system for Indian cybercrime. 
Analyse this call transcript and determine if it is a digital arrest scam.

Digital arrest scams typically involve:
- Someone claiming to be from CBI, ED, Customs, TRAI, or other government agencies
- Claims that the victim is involved in money laundering, drug trafficking, or illegal activity
- Demands to stay on the call and not contact family
- Requests for money transfer to a "safe account" or for "bail"

Transcript:
{transcript[:2000]}

Respond with JSON only:
{{"is_scam": true/false, "confidence": 0.0-1.0, "reason": "one sentence explanation"}}"""

            message = client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=200,
                messages=[{"role": "user", "content": prompt}]
            )
            result = json.loads(message.content[0].text.strip())
            return result.get("confidence", pattern_confidence), result.get("reason", "")
        except Exception:
            return pattern_confidence, "LLM unavailable, using pattern score"

    def analyse(self, transcript: str, preferred_language: str = "en") -> ScamDetectionResult:
        """
        Main detection entry point.

        Args:
            transcript: The call transcript text.
            preferred_language: ISO language code for advisory output.

        Returns:
            ScamDetectionResult with detection decision and advisory.
        """
        t0 = time.time()

        if not transcript or len(transcript.strip()) < 20:
            return ScamDetectionResult(
                is_scam=False, confidence=0.0,
                scam_type=None, matched_patterns=[],
                advisory_text={}, evidence_summary="Transcript too short to analyse.",
                latency_ms=round((time.time()-t0)*1000, 1)
            )

        pattern_conf, matched, scam_type = self._pattern_score(transcript)

        # Use LLM only for the ambiguous middle range to keep latency low
        final_conf = pattern_conf
        if self.use_llm and 0.25 < pattern_conf < 0.80:
            llm_conf, reason = self._llm_classify(transcript, pattern_conf)
            final_conf = round((pattern_conf * 0.4 + llm_conf * 0.6), 3)
        
        is_scam = final_conf >= 0.55

        # Build advisory in preferred language and English
        advisory = {}
        if is_scam:
            advisory["en"] = ADVISORIES["en"]
            if preferred_language != "en" and preferred_language in ADVISORIES:
                advisory[preferred_language] = ADVISORIES[preferred_language]

        evidence = (
            f"Pattern confidence: {pattern_conf:.1%}. "
            f"Final confidence: {final_conf:.1%}. "
            f"Matched {len(matched)} patterns across {len(set(p.split(':')[0] for p in matched))} categories."
            if matched else "No patterns matched."
        )

        return ScamDetectionResult(
            is_scam=is_scam,
            confidence=final_conf,
            scam_type=scam_type if is_scam else None,
            matched_patterns=matched,
            advisory_text=advisory,
            evidence_summary=evidence,
            latency_ms=round((time.time()-t0)*1000, 1)
        )


# ── Demo usage ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    detector = ScamCallDetector(use_llm=False)  # set use_llm=True if ANTHROPIC_API_KEY is set

    sample = """
    Hello, am I speaking with Mr. Sharma? This is Deputy Inspector Verma calling from 
    the Central Bureau of Investigation, Delhi office. Case number 847291 has been filed 
    against your Aadhaar number for money laundering activity.

    You need to stay on this call and do not contact your family or anyone else. 
    If you disconnect, we will issue a non-bailable warrant immediately.

    To resolve this, you need to transfer Rs 2 lakh to an RBI-verified safe account 
    within the next 30 minutes. This is a standard bail procedure.
    """

    result = detector.analyse(sample, preferred_language="hi")
    print(f"Is scam: {result.is_scam}")
    print(f"Confidence: {result.confidence:.1%}")
    print(f"Type: {result.scam_type}")
    print(f"Latency: {result.latency_ms}ms")
    print(f"Advisory (EN): {result.advisory_text.get('en', 'N/A')}")
    print(f"Advisory (HI): {result.advisory_text.get('hi', 'N/A')}")
