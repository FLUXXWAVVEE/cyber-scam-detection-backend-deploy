import math
from typing import Dict, Any, List

def calculate_entropy(text: str) -> float:
    """Calculates Shannon entropy of characters in a string."""
    if not text:
        return 0.0
    probabilities = [float(text.count(c)) / len(text) for c in set(text)]
    entropy = -sum([p * math.log2(p) for p in probabilities])
    return entropy

def extract_lexical_features(text: str, tokens: List[str]) -> Dict[str, Any]:
    """Computes lexical statistics from raw text and token arrays."""
    char_count = len(text) if text else 0
    token_count = len(tokens)
    
    avg_word_len = 0.0
    if token_count > 0:
        avg_word_len = sum(len(w) for w in tokens) / token_count
        
    return {
        "char_count": char_count,
        "token_count": token_count,
        "avg_word_length": avg_word_len,
        "entropy": calculate_entropy(text)
    }
