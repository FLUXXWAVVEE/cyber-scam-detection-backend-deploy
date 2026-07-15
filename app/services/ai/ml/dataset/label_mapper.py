from typing import Any, Optional

SCAM_LABELS = {
    "scam", "spam", "phish", "phishing", "fraud", "malicious", "attack", "1", 1, True, "true", "yes"
}

SAFE_LABELS = {
    "safe", "legitimate", "ham", "clean", "normal", "0", 0, False, "false", "no"
}

class LabelMapper:
    """Standardizes arbitrary raw dataset labels into canonical 'scam' or 'safe' representations."""
    
    def map_label(self, val: Any) -> str:
        """Normalizes and maps raw label values to 'scam' or 'safe'.
        
        Defaults to 'safe' if label cannot be mapped.
        """
        if val is None:
            return "safe"
            
        if isinstance(val, str):
            clean_val = val.strip().lower()
        else:
            clean_val = val
            
        # Match checks
        if clean_val in SCAM_LABELS:
            return "scam"
        if clean_val in SAFE_LABELS:
            return "safe"
            
        # Guess from partial patterns
        if isinstance(clean_val, str):
            if any(p in clean_val for p in ("scam", "spam", "phish", "fraud", "malic")):
                return "scam"
            if any(p in clean_val for p in ("safe", "legit", "ham", "clean", "normal")):
                return "safe"
                
        return "safe"
