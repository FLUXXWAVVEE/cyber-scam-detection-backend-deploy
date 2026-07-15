from typing import Any, List, Optional, Tuple
from app.schemas.analysis import IndicatorMatch, ThreatIntelReport, ComponentStatusState
from app.services.interfaces.ocr import OCRServiceInterface
from app.services.interfaces.nlp import NLPServiceInterface
from app.services.interfaces.ml import MLDetectionServiceInterface
from app.services.interfaces.indicators import ScamIndicatorServiceInterface
from app.services.interfaces.threat_intelligence import ThreatIntelligenceServiceInterface
from app.services.interfaces.risk import RiskScoringServiceInterface
from app.services.interfaces.explanation import ExplanationServiceInterface
from app.services.interfaces.recommendations import RecommendationServiceInterface

class UnimplementedOCRService(OCRServiceInterface):
    def extract_text(self, file_path: str) -> Tuple[Optional[str], Optional[int], list]:
        # Return empty/null outputs honest for this phase
        return None, None, []

class UnimplementedNLPService(NLPServiceInterface):
    def preprocess_text(self, text: str) -> Any:
        return None

class UnimplementedMLDetectionService(MLDetectionServiceInterface):
    def predict_scam(self, nlp_features: Any) -> Tuple[Optional[str], Optional[int]]:
        return None, None

class UnimplementedScamIndicatorService(ScamIndicatorServiceInterface):
    def detect_indicators(self, text: str) -> Tuple[List[IndicatorMatch], Optional[int]]:
        return [], None

class UnimplementedThreatIntelligenceService(ThreatIntelligenceServiceInterface):
    def analyze_urls(self, urls: List[str]) -> ThreatIntelReport:
        return ThreatIntelReport(status=ComponentStatusState.UNAVAILABLE)

class UnimplementedRiskScoringService(RiskScoringServiceInterface):
    def calculate_risk(
        self,
        ml_confidence: Optional[int],
        indicator_score: Optional[int],
        threat_score: Optional[int],
        ocr_confidence: Optional[int] = None,
        metadata_confidence: Optional[int] = None
    ) -> dict:
        return {
            "risk_score": None,
            "risk_level": None,
            "confidence": None,
            "contributors": [],
            "weights_used": {}
        }

class UnimplementedExplanationService(ExplanationServiceInterface):
    def generate_explanation(self, indicators: List[IndicatorMatch], prediction: Optional[str]) -> str:
        return "Explanation is not implemented in the current backend foundation phase."

class UnimplementedRecommendationService(RecommendationServiceInterface):
    def generate_recommendations(self, prediction: Optional[str], risk_level: Optional[str]) -> List[str]:
        return []
