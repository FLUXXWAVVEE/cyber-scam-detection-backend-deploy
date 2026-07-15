import string
from typing import Dict, Any

def extract_statistical_features(text: str) -> Dict[str, Any]:
    """Computes density and character frequency distribution statistics."""
    if not text:
        return {
            "caps_ratio": 0.0,
            "digit_ratio": 0.0,
            "punctuation_density": 0.0,
            "emoji_ratio": 0.0
        }
        
    total_chars = len(text)
    caps_count = sum(1 for c in text if c.isupper())
    digits_count = sum(1 for c in text if c.isdigit())
    punct_count = sum(1 for c in text if c in string.punctuation)
    
    # Estimate emoji/pictographs count
    # Emojis reside in specific high unicode regions
    emoji_count = sum(1 for c in text if ord(c) > 0x2000 and ord(c) != 0x200d)
    
    return {
        "caps_ratio": caps_count / total_chars,
        "digit_ratio": digits_count / total_chars,
        "punctuation_density": punct_count / total_chars,
        "emoji_ratio": emoji_count / total_chars
    }
