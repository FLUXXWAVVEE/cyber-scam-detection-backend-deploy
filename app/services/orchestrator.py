import uuid
import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional
from app.schemas.common import InputType, AnalysisStatus, ComponentStatusState
from app.schemas.analysis import (
    AnalysisResponse, IndicatorMatch, ThreatIntelReport,
    ThreatProviderDetail, ThreatUrlDetail
)
from app.services.interfaces.ocr import OCRServiceInterface
from app.services.interfaces.nlp import NLPServiceInterface
from app.services.interfaces.ml import MLDetectionServiceInterface
from app.services.interfaces.indicators import ScamIndicatorServiceInterface
from app.services.interfaces.threat_intelligence import ThreatIntelligenceServiceInterface
from app.services.interfaces.risk import RiskScoringServiceInterface
from app.services.interfaces.explanation import ExplanationServiceInterface
from app.services.interfaces.recommendations import RecommendationServiceInterface

from app.services.ai.telemetry.tracker import PipelineTelemetryTracker, TelemetryContext
from app.services.ai.url_analysis.extractor import extract_urls
from app.services.ai.features.extractor import FeatureExtractor

from app.core.config import settings

logger = logging.getLogger("app.services.orchestrator")

class AnalysisOrchestrator:
    """Orchestrator coordinating pipeline workflows, tracking latency, and managing failures."""
    
    def __init__(
        self,
        ocr_service: OCRServiceInterface,
        nlp_service: NLPServiceInterface,
        ml_service: MLDetectionServiceInterface,
        indicator_service: ScamIndicatorServiceInterface,
        threat_service: ThreatIntelligenceServiceInterface,
        risk_service: RiskScoringServiceInterface,
        explanation_service: ExplanationServiceInterface,
        recommendation_service: RecommendationServiceInterface
    ):
        self.ocr_service = ocr_service
        self.nlp_service = nlp_service
        self.ml_service = ml_service
        self.indicator_service = indicator_service
        self.threat_service = threat_service
        self.risk_service = risk_service
        self.explanation_service = explanation_service
        self.recommendation_service = recommendation_service
        
        from app.services.ai.inference import RuntimeInferenceService
        self.inference_service = RuntimeInferenceService(
            ocr_service=ocr_service,
            nlp_service=nlp_service,
            ml_service=ml_service,
            indicator_service=indicator_service,
            threat_service=threat_service,
            risk_service=risk_service,
            explanation_service=explanation_service,
            recommendation_service=recommendation_service
        )

    def analyze(
        self,
        input_type: InputType,
        request_id: str,
        content: Optional[str] = None,
        file_path: Optional[str] = None,
        sender: Optional[str] = None,
        subject: Optional[str] = None,
        file_hash: Optional[str] = None
    ) -> AnalysisResponse:
        # Create InferenceContext
        from app.services.ai.context import InferenceContext
        ctx = InferenceContext(request_id=request_id, input_type=input_type, raw_content=content)
        ctx.sender = sender
        ctx.subject = subject
        ctx.file_hash = file_hash
        
        # Execute stateless inference
        self.inference_service.execute_inference(ctx, file_path=file_path)
        
        # Check if the active pipelines are completely disabled (defaults of foundation phase)
        is_active = (
            settings.ML_ENABLED or
            settings.NLP_ENABLED or
            settings.OCR_ENABLED or
            settings.THREAT_INTELLIGENCE_ENABLED
        )
        
        # Also check if we are using the explicit unimplemented stub services
        is_stub = (
            "Unimplemented" in self.ml_service.__class__.__name__ or
            "Unimplemented" in self.risk_service.__class__.__name__
        )
        
        if not is_active or is_stub:
            overall_status = AnalysisStatus.NOT_IMPLEMENTED
            pred_label = None
            risk_level = None
            risk_score = None
            ml_confidence = None
            indicator_score = None
            threat_score = None
            explanation = "AI Analysis service is not implemented in the current backend foundation phase."
            recommendations = []
            reasons = []
            contributors = []
            weights = {}
        else:
            # -----------------------------------------------------------
            # Calibrated Multi-Signal Decision Logic
            # -----------------------------------------------------------
            # Three independent classification channels. ML alone is NEVER
            # sufficient — it must be corroborated by at least one Rule match
            # or Threat Intel hit to avoid false positives on legitimate text.
            # -----------------------------------------------------------
            rules_cutoff  = getattr(settings, "DECISION_RULES_CUTOFF",  25)
            threat_cutoff = getattr(settings, "DECISION_THREAT_CUTOFF", 40)

            indicator_score_val = ctx.indicator_score or 0
            threat_score_val    = ctx.threat_score    or 0
            risk_score_val      = ctx.risk_score      or 0

            # Channel 1 – Rule Engine independently detects strong indicator(s)
            is_scam_by_rules = indicator_score_val >= rules_cutoff

            # Channel 2 – Threat Intel independently flags a known malicious resource
            is_scam_by_threat = threat_score_val >= threat_cutoff

            # Channel 3 – ML predicts scam AND at least one rule or threat signal agrees
            ml_corroborated = (
                ctx.ml_prediction == "scam" and
                (indicator_score_val > 0 or threat_score_val >= 20)
            )

            # Elevated overall risk can also confirm when ML + high risk_score align
            cutoff = getattr(settings, "DECISION_CUTOFF_SCORE", 40)
            is_high_risk_confirmed = (
                risk_score_val >= cutoff and
                (indicator_score_val > 0 or threat_score_val > 0)
            )

            if is_scam_by_rules or is_scam_by_threat or ml_corroborated or is_high_risk_confirmed:
                pred_label = "scam"
            else:
                pred_label = "safe"

            logger.info(
                "Decision gate — rules=%d(>=%d):%s | threat=%d(>=%d):%s | "
                "ml_corroborated:%s | high_risk_confirmed:%s → %s",
                indicator_score_val, rules_cutoff,  is_scam_by_rules,
                threat_score_val,    threat_cutoff, is_scam_by_threat,
                ml_corroborated, is_high_risk_confirmed, pred_label,
            )

            if any(v == ComponentStatusState.FAILED for v in ctx.component_statuses.values()):
                overall_status = AnalysisStatus.PARTIAL_SUCCESS
            else:
                overall_status = AnalysisStatus.COMPLETED
            risk_level = ctx.risk_level
            risk_score = ctx.risk_score
            ml_confidence = ctx.ml_confidence
            indicator_score = ctx.indicator_score
            threat_score = ctx.threat_score
            explanation = ctx.summary
            recommendations = ctx.recommendations
            reasons = ctx.reasons
            contributors = ctx.risk_contributors
            weights = ctx.weights_used
            
        response = AnalysisResponse(
            analysis_id=str(uuid.uuid4()),
            request_id=ctx.request_id,
            status=overall_status,
            input_type=ctx.input_type,
            prediction=pred_label,
            risk_level=risk_level,
            risk_score=risk_score,
            ml_confidence=ml_confidence,
            indicator_score=indicator_score,
            threat_score=threat_score,
            summary=explanation,
            indicators=ctx.indicators,
            threat_intelligence=ctx.threat_intel_report or ThreatIntelReport(status=ComponentStatusState.UNAVAILABLE),
            extracted_text=ctx.extracted_text,
            ocr_confidence=ctx.ocr_confidence,
            recommendations=recommendations,
            warnings=ctx.warnings,
            component_statuses=ctx.component_statuses,
            prediction_domain=ctx.prediction_domain,
            qr_payload=ctx.qr_payload,
            model_version=ctx.model_version,
            experiment_id=ctx.experiment_id,
            reasons=reasons,
            risk_contributors=contributors,
            weights_used=weights
        )
        return response
