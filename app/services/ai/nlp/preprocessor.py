import re
from typing import Any, Dict, List
from app.services.interfaces.nlp import NLPServiceInterface
from app.services.ai.nlp.cleaner import clean_text, strip_emojis

class NLPPreprocessor(NLPServiceInterface):
    """Preprocessor mapping raw text into cleaned, normalized token structures."""
    
    def preprocess_text(self, text: str) -> Dict[str, Any]:
        """Cleans input strings, isolates plain tokens, and matches stop words.
        
        Args:
            text: Raw input string from SMS, WhatsApp, Email, etc.
            
        Returns:
            Dict containing cleaned text, tokens list, and basic vocabulary details.
        """
        if not text:
            return {
                "raw_text": "",
                "clean_text": "",
                "tokens": [],
                "length": 0
            }
            
        cleaned = clean_text(text)
        cleaned_no_emoji = strip_emojis(cleaned)
        
        # Simple whitespace tokenization fallback (pluggable with spaCy later)
        tokens = [t for t in re.split(r"[^\w]+", cleaned_no_emoji) if t]
        
        return {
            "raw_text": text,
            "clean_text": cleaned,
            "tokens": tokens,
            "length": len(cleaned)
        }
