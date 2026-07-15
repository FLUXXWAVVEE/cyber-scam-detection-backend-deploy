from typing import Dict, Any, List

# Basic list of semantic keyword patterns (e.g. lottery, cash, bank, lock, prize)
SCAM_KEYWORDS = {
    "lottery", "prize", "won", "claim", "verify", "suspend", "locked", "urgent", "security", "update", "bank",
    "card", "otp", "password", "pin", "payment", "upi", "crypto", "refund"
}

def extract_semantic_features(tokens: List[str]) -> Dict[str, Any]:
    """Computes basic keyword match ratios (pluggable with sentence embeddings)."""
    if not tokens:
        return {
            "scam_keyword_ratio": 0.0,
            "scam_keyword_count": 0
        }
        
    match_count = sum(1 for t in tokens if t.lower() in SCAM_KEYWORDS)
    ratio = match_count / len(tokens)
    
    return {
        "scam_keyword_ratio": ratio,
        "scam_keyword_count": match_count
    }
