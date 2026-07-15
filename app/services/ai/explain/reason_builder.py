from typing import List, Optional
from app.schemas.analysis import IndicatorMatch
from app.services.interfaces.explanation import ExplanationServiceInterface

class ExplainableAIReasonBuilder(ExplanationServiceInterface):
    """Generates plain language reasons explaining prediction outputs based on matched patterns."""
    
    def generate_explanation(self, indicators: List[IndicatorMatch], prediction: Optional[str]) -> str:
        """Translates rule matches and security status codes into human-readable text.
        
        Args:
            indicators: List of matched linguistic or rule alerts.
            prediction: Authoritative prediction class (scam or safe).
            
        Returns:
            Plain-text narrative string.
        """
        if not indicators and not prediction:
            return "No suspicious indicators were detected in the input content."
            
        points = []
        if indicators:
            points.append(f"Detected {len(indicators)} scam indicator(s):")
            for idx, ind in enumerate(indicators):
                points.append(f"- {ind.label} ({ind.severity} Severity): Evidence matched: '{ind.evidence}'")
                
        if prediction == "scam":
            points.append("The machine learning inference engine flagged this communication patterns as highly correlated with phishing scams.")
        elif prediction == "safe":
            points.append("The machine learning inference patterns suggest this communication structure is typical of standard messaging.")
            
        return "\n".join(points)
