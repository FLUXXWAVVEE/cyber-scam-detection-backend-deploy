from typing import List, Optional
from app.services.interfaces.recommendations import RecommendationServiceInterface

class RecommendationMitigator(RecommendationServiceInterface):
    """Provides specific safe action mitigations mapped to dynamic risk and rule categories."""
    
    def generate_recommendations(self, prediction: Optional[str], risk_level: Optional[str]) -> List[str]:
        """Maps dynamic risk outputs into mitigation checklist instructions.
        
        Args:
            prediction: Prediction class ('scam' or 'safe').
            risk_level: Risk classification category ('low', 'medium', 'high').
            
        Returns:
            List of safe next-step actions.
        """
        recommendations = []
        
        if risk_level == "high" or prediction == "scam":
            recommendations.extend([
                "Do not click this link.",
                "Verify the sender independently.",
                "Contact your bank directly.",
                "Block the sender.",
                "Report this message."
            ])
        elif risk_level == "medium":
            recommendations.extend([
                "Verify the sender independently.",
                "Do not click this link unless absolutely sure.",
                "Block the sender if unwanted."
            ])
        else:
            recommendations.extend([
                "Ignore and delete the message."
            ])
            
        return recommendations
