import pytest
from typing import Tuple, Optional
from app.schemas.common import InputType, AnalysisStatus, ComponentStatusState
from app.services.orchestrator import AnalysisOrchestrator
from app.services.interfaces.ocr import OCRServiceInterface
from app.services.unavailable.explicit_unavailable_services import (
    UnimplementedOCRService, UnimplementedNLPService, UnimplementedMLDetectionService,
    UnimplementedScamIndicatorService, UnimplementedThreatIntelligenceService,
    UnimplementedRiskScoringService, UnimplementedExplanationService,
    UnimplementedRecommendationService
)

# Test-only stub class for verifying OCR interactions
class StubOCRService(OCRServiceInterface):
    def extract_text(self, file_path: str) -> Tuple[Optional[str], Optional[int], list]:
        return "Stub extracted scam text", 99, ["Stub warning"]

def test_orchestrator_zero_fabricated_output():
    # Arrange: Build using unconfigured service boundaries
    orch = AnalysisOrchestrator(
        ocr_service=UnimplementedOCRService(),
        nlp_service=UnimplementedNLPService(),
        ml_service=UnimplementedMLDetectionService(),
        indicator_service=UnimplementedScamIndicatorService(),
        threat_service=UnimplementedThreatIntelligenceService(),
        risk_service=UnimplementedRiskScoringService(),
        explanation_service=UnimplementedExplanationService(),
        recommendation_service=UnimplementedRecommendationService()
    )
    
    # Act
    res = orch.analyze(InputType.SMS, "test-req-id", content="Standard test content")
    
    # Assert: Honest unconfigured data structures
    assert res.status == AnalysisStatus.NOT_IMPLEMENTED
    assert res.prediction is None
    assert res.risk_level is None
    assert res.risk_score is None
    assert res.ml_confidence is None
    assert res.indicator_score is None
    assert res.threat_score is None
    assert res.extracted_text == "Standard test content"
    assert len(res.indicators) == 0
    assert len(res.recommendations) == 0

def test_orchestrator_ocr_skipped_for_text():
    orch = AnalysisOrchestrator(
        ocr_service=UnimplementedOCRService(),
        nlp_service=UnimplementedNLPService(),
        ml_service=UnimplementedMLDetectionService(),
        indicator_service=UnimplementedScamIndicatorService(),
        threat_service=UnimplementedThreatIntelligenceService(),
        risk_service=UnimplementedRiskScoringService(),
        explanation_service=UnimplementedExplanationService(),
        recommendation_service=UnimplementedRecommendationService()
    )
    res = orch.analyze(InputType.SMS, "test-req-id", content="Verify OTP code.")
    # OCR is skipped for text submission channels
    assert res.component_statuses["ocr"] == ComponentStatusState.SKIPPED
    assert res.component_statuses["nlp"] == ComponentStatusState.UNAVAILABLE

def test_orchestrator_screenshot_invokes_ocr_boundary():
    # Inject test-only Stub to verify OCR component call routing
    stub_ocr = StubOCRService()
    orch = AnalysisOrchestrator(
        ocr_service=stub_ocr,
        nlp_service=UnimplementedNLPService(),
        ml_service=UnimplementedMLDetectionService(),
        indicator_service=UnimplementedScamIndicatorService(),
        threat_service=UnimplementedThreatIntelligenceService(),
        risk_service=UnimplementedRiskScoringService(),
        explanation_service=UnimplementedExplanationService(),
        recommendation_service=UnimplementedRecommendationService()
    )
    
    res = orch.analyze(
        input_type=InputType.SCREENSHOT,
        request_id="test-req-id",
        file_path="mock/temp/path.png"
    )
    
    # Check that OCR ran successfully using the stub service
    assert res.component_statuses["ocr"] == ComponentStatusState.COMPLETED
    assert res.extracted_text == "Stub extracted scam text"
    assert res.ocr_confidence == 99
    
    # NLP and other components still read unavailable
    assert res.component_statuses["nlp"] == ComponentStatusState.UNAVAILABLE
    assert res.prediction is None
