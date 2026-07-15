from typing import Dict, Any, List

def extract_behavioral_features(
    tokens: List[str],
    url_count: int
) -> Dict[str, Any]:
    """Extracts features denoting behavioral scam patterns (co-occurrences of urgent/link keys)."""
    has_urgent = any(t in ("urgent", "verify", "suspend", "locked", "immediately") for t in tokens)
    has_financial = any(t in ("payment", "upi", "bank", "card", "cash", "refund", "inr") for t in tokens)
    
    return {
        "is_urgent_with_link": has_urgent and url_count > 0,
        "is_financial_with_link": has_financial and url_count > 0,
        "urgency_flag": has_urgent,
        "financial_flag": has_financial
    }
