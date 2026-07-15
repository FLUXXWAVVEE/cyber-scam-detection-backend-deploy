from fastapi import Depends
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.core.config import settings
from app.services.orchestrator import AnalysisOrchestrator
from app.repositories.interface import AnalysisRepositoryInterface
from app.repositories.in_memory import in_memory_repo
from app.repositories.sqlalchemy import (
    SQLAlchemyAnalysisRepository,
    SQLAlchemyUserRepository,
    SQLAlchemySessionRepository
)

# Import actual active AI Pipeline implementations
from app.services.ai.ocr.easyocr_adapter import EasyOCRAdapter
from app.services.ai.nlp.preprocessor import NLPPreprocessor
from app.services.ai.ml.registry import ModelRegistry
from app.services.ai.rules.rule_engine import ScamRuleIndicatorEngine
from app.services.ai.threat_intel.aggregator import ThreatIntelligenceAggregator
from app.services.ai.risk.hybrid_engine import HybridRiskScoringEngine
from app.services.ai.explain.reason_builder import ExplainableAIReasonBuilder
from app.services.ai.recommendations.mitigator import RecommendationMitigator

# Instantiate global service singletons
ocr_service = EasyOCRAdapter()
nlp_service = NLPPreprocessor()
ml_service = ModelRegistry()
indicator_service = ScamRuleIndicatorEngine()
threat_service = ThreatIntelligenceAggregator()
risk_service = HybridRiskScoringEngine()
explanation_service = ExplainableAIReasonBuilder()
recommendation_service = RecommendationMitigator()

def get_analysis_repository(db: Session = Depends(get_db)) -> AnalysisRepositoryInterface:
    """Returns the database-backed or fallback repository depending on settings."""
    if settings.DATABASE_ENABLED:
        return SQLAlchemyAnalysisRepository(db)
    return in_memory_repo

def get_user_repository(db: Session = Depends(get_db)) -> SQLAlchemyUserRepository:
    """Returns the SQLAlchemy user repository instance."""
    return SQLAlchemyUserRepository(db)

def get_session_repository(db: Session = Depends(get_db)) -> SQLAlchemySessionRepository:
    """Returns the SQLAlchemy session repository instance."""
    return SQLAlchemySessionRepository(db)

def get_orchestrator() -> AnalysisOrchestrator:
    """Returns an orchestrator instance configured with active AI pipeline stages."""
    return AnalysisOrchestrator(
        ocr_service=ocr_service,
        nlp_service=nlp_service,
        ml_service=ml_service,
        indicator_service=indicator_service,
        threat_service=threat_service,
        risk_service=risk_service,
        explanation_service=explanation_service,
        recommendation_service=recommendation_service
    )
