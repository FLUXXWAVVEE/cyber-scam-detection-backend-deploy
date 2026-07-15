import re
import logging
from typing import List, Tuple, Dict, Any
from app.schemas.analysis import IndicatorMatch
from app.services.interfaces.indicators import ScamIndicatorServiceInterface

logger = logging.getLogger("app.services.ai.rules.engine")

DEFAULT_RULES = [
    {
        "type": "urgency",
        "label": "Urgency & Coercion",
        "severity": "High",
        "score_weight": 25,
        "keywords": ["immediately", "urgent", "urgently", "action required", "within 24 hours", "suspended", "suspension", "blocked", "locked"]
    },
    {
        "type": "financial_bait",
        "label": "Financial Bait / Rewards",
        "severity": "Medium",
        "score_weight": 20,
        "keywords": ["won", "lottery", "cash prize", "reward", "selected", "free gift", "claim now"]
    },
    {
        "type": "impersonation",
        "label": "Identity Impersonation",
        "severity": "High",
        "score_weight": 30,
        "keywords": ["income tax", "customs department", "bank support", "customer care", "police department", "support support"]
    },
    {
        "type": "credential_harvesting",
        "label": "Credential & OTP Harvesting",
        "severity": "High",
        "score_weight": 35,
        "keywords": ["share otp", "verify password", "send pin", "credit card details", "cvv", "kyc update", "kyc"]
    },
    {
        "type": "payment_request",
        "label": "Suspicious UPI/Payment Instructions",
        "severity": "High",
        "score_weight": 25,
        "keywords": ["transfer fund", "pay processing fee", "scan qr", "deposit money", "upi link"]
    }
]

class ScamRuleIndicatorEngine(ScamIndicatorServiceInterface):
    """Scam keyword and regular expression rule matcher engine."""
    
    def __init__(self, rules: List[Dict[str, Any]] = None):
        # Configure rule set from centralized config (defaults to DEFAULT_RULES)
        self.rules = rules if rules is not None else DEFAULT_RULES
        
    def detect_indicators(self, text: str) -> Tuple[List[IndicatorMatch], int]:
        """Scans input text for configured language and semantic indicators.
        
        Args:
            text: Raw or cleaned text to match against.
            
        Returns:
            Tuple[List[IndicatorMatch], int] -> Indicator matches and normalized score (capped at 100).
        """
        if not text:
            return [], 0
            
        matches = []
        total_score = 0
        text_lower = text.lower()
        
        for rule in self.rules:
            matched_evidence = []
            for kw in rule["keywords"]:
                if kw in text_lower:
                    # Find matching segment or context snippet
                    idx = text_lower.find(kw)
                    start = max(0, idx - 15)
                    end = min(len(text), idx + len(kw) + 15)
                    snippet = text[start:end].strip()
                    matched_evidence.append(f"...{snippet}...")
                    
            if matched_evidence:
                matches.append(IndicatorMatch(
                    type=rule["type"],
                    label=rule["label"],
                    severity=rule["severity"],
                    evidence="; ".join(matched_evidence)
                ))
                total_score += rule["score_weight"]
                
        # Normalize and cap the score at 100
        normalized_score = min(100, total_score)
        
        logger.info(f"Rules engine matched {len(matches)} indicators. Raw score sum: {total_score}, normalized: {normalized_score}")
        return matches, normalized_score
