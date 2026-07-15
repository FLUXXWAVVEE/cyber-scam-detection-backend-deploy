import logging
from typing import Optional, Tuple
from app.services.interfaces.risk import RiskScoringServiceInterface
from app.core.config import settings

logger = logging.getLogger("app.services.ai.risk.engine")

DEFAULT_WEIGHTS = {
    "rules": 0.40,
    "threat": 0.30,
    "ml": 0.30,
    "ocr": 0.0,
    "metadata": 0.0
}

class HybridRiskScoringEngine(RiskScoringServiceInterface):
    """Combines Rule, Threat Intel, and ML inference probabilities using normalized weights."""
    
    def __init__(self, weights: dict = None):
        self.weights = weights if weights is not None else DEFAULT_WEIGHTS
        
    def calculate_risk(
        self,
        ml_confidence: Optional[int],
        indicator_score: Optional[int],
        threat_score: Optional[int],
        ocr_confidence: Optional[int] = None,
        metadata_confidence: Optional[int] = None
    ) -> dict:
        """Calculates normalized hybrid risk score and maps to qualitative risk levels.
        
        Gracefully handles unavailable (None) score contributions by redistributing active weights.
        """
        score_terms = []
        active_weight_sum = 0.0
        contributors = []
        
        # Centralized weights configurations
        rules_w = self.weights.get("rules", 0.40)
        threat_w = self.weights.get("threat", 0.30)
        ml_w = self.weights.get("ml", 0.30)
        ocr_w = self.weights.get("ocr", 0.0)
        metadata_w = self.weights.get("metadata", 0.0)

        # 1. Rules/Indicator score
        if indicator_score is not None:
            score_terms.append(indicator_score * rules_w)
            active_weight_sum += rules_w
            contributors.append("rules")
            
        # 2. Threat Intelligence score
        if threat_score is not None:
            score_terms.append(threat_score * threat_w)
            active_weight_sum += threat_w
            contributors.append("threat")
            
        # 3. Machine Learning score
        if ml_confidence is not None:
            score_terms.append(ml_confidence * ml_w)
            active_weight_sum += ml_w
            contributors.append("ml")

        # 4. OCR score
        if ocr_confidence is not None and ocr_w > 0:
            score_terms.append(ocr_confidence * ocr_w)
            active_weight_sum += ocr_w
            contributors.append("ocr")

        # 5. Metadata score
        if metadata_confidence is not None and metadata_w > 0:
            score_terms.append(metadata_confidence * metadata_w)
            active_weight_sum += metadata_w
            contributors.append("metadata")
            
        # Fallback if no components are active
        if active_weight_sum == 0.0:
            logger.warning("No active risk scoring component values received. Defaulting to low (0).")
            return {
                "risk_score": 0,
                "risk_level": "low",
                "confidence": 0.0,
                "contributors": [],
                "weights_used": self.weights
            }
            
        # Compute combined score and normalize by active weights
        raw_combined = sum(score_terms)
        weighted_average = int(raw_combined / active_weight_sum)
        
        # Check active risk contributors showing risk
        contrib_threshold = getattr(settings, "RISK_CONTRIBUTOR_THRESHOLD", 20)
        contrib_count = 0
        if indicator_score is not None and indicator_score >= contrib_threshold:
            contrib_count += 1
        if threat_score is not None and threat_score >= contrib_threshold:
            contrib_count += 1
        if ml_confidence is not None and ml_confidence >= contrib_threshold:
            contrib_count += 1
        if ocr_confidence is not None and ocr_confidence >= contrib_threshold and ocr_w > 0:
            contrib_count += 1
        if metadata_confidence is not None and metadata_confidence >= contrib_threshold and metadata_w > 0:
            contrib_count += 1

        # Apply boost dynamically from settings config
        boost = 0
        if contrib_count >= 3:
            boost = getattr(settings, "RISK_BOOST_THREE_CONTRIBUTORS", 35)
        elif contrib_count >= 2:
            boost = getattr(settings, "RISK_BOOST_TWO_CONTRIBUTORS", 20)
            
        normalized_score = weighted_average + boost
        
        # Conservative Maximum Capping: High certainty indicators (rules, threat, ocr, metadata) are capped directly.
        # ML confidence is capped if it is extremely confident (>= 80) to avoid false positives on legitimate transaction texts.
        max_high_certainty_score = max(
            indicator_score if indicator_score is not None else 0,
            threat_score if threat_score is not None else 0,
            ocr_confidence if ocr_confidence is not None else 0,
            metadata_confidence if metadata_confidence is not None else 0,
            ml_confidence if (ml_confidence is not None and ml_confidence >= 80) else 0
        )
        normalized_score = max(normalized_score, max_high_certainty_score)
        
        # Clamp to [0, 100] range
        normalized_score = max(0, min(100, normalized_score))
        
        # Determine risk level from settings boundaries
        if normalized_score >= settings.RISK_THRESHOLD_HIGH:
            risk_level = "high"
        elif normalized_score >= settings.RISK_THRESHOLD_MEDIUM:
            risk_level = "medium"
        else:
            risk_level = "low"
            
        # Estimate overall confidence based on active weights sum
        confidence = round(active_weight_sum, 2)
            
        logger.info(f"Hybrid risk score calculated: {normalized_score} ({risk_level}). Active weight: {active_weight_sum}, boost: {boost}, max_high_certainty: {max_high_certainty_score}")
        
        return {
            "risk_score": normalized_score,
            "risk_level": risk_level,
            "confidence": confidence,
            "contributors": contributors,
            "weights_used": {
                "rules": rules_w,
                "threat": threat_w,
                "ml": ml_w,
                "ocr": ocr_w,
                "metadata": metadata_w
            }
        }
