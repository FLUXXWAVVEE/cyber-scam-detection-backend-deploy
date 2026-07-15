from typing import Dict, Any, List, Optional
from app.schemas.common import InputType, ComponentStatusState

class InferenceContext:
    """Carries states progressively through the unified runtime scan pipeline."""
    
    def __init__(self, request_id: str, input_type: InputType, raw_content: Optional[str] = None):
        self.request_id = request_id
        self.input_type = input_type
        self.file_hash: Optional[str] = None
        
        # EML attributes
        self.raw_content = raw_content
        self.sender: Optional[str] = None
        self.subject: Optional[str] = None
        self.recipients: List[str] = []
        self.cc_bcc: List[str] = []
        self.date_str: Optional[str] = None
        self.attachments_metadata: List[str] = []
        
        # OCR & QR
        self.extracted_text: Optional[str] = None
        self.ocr_confidence: Optional[int] = None
        self.qr_payload: Optional[str] = None
        
        # Features
        self.tokens: List[str] = []
        self.features: Dict[str, Any] = {}
        
        # Registry Details
        self.prediction_domain: Optional[str] = None
        self.ml_prediction: Optional[str] = None
        self.ml_confidence: Optional[int] = None
        self.model_version: Optional[str] = None
        self.experiment_id: Optional[str] = None
        
        # Downstream Threat Intel & Rules
        self.indicators: List[Any] = []
        self.indicator_score: Optional[int] = None
        self.threat_intel_report: Optional[Any] = None
        self.threat_score: Optional[int] = None
        
        # Combined Fusion Outcomes
        self.risk_score: Optional[int] = None
        self.risk_level: Optional[str] = None
        self.fused_risk_confidence: Optional[float] = None
        self.risk_contributors: List[str] = []
        self.weights_used: Dict[str, float] = {}
        
        # Outcomes
        self.summary: str = "No suspicious indicators were detected in the input content."
        self.reasons: List[str] = []
        self.recommendations: List[str] = []
        
        # Latency & statuses
        self.component_statuses: Dict[str, ComponentStatusState] = {
            "validation": ComponentStatusState.COMPLETED,
            "ocr": ComponentStatusState.PENDING,
            "qr": ComponentStatusState.PENDING,
            "nlp": ComponentStatusState.PENDING,
            "url_analysis": ComponentStatusState.PENDING,
            "features": ComponentStatusState.PENDING,
            "indicators": ComponentStatusState.PENDING,
            "threat_intelligence": ComponentStatusState.PENDING,
            "ml": ComponentStatusState.PENDING,
            "risk_scoring": ComponentStatusState.PENDING,
            "explanation": ComponentStatusState.PENDING,
            "recommendations": ComponentStatusState.PENDING
        }
        self.warnings: List[str] = []
        self.errors: List[str] = []
        self.latency_ms: Optional[int] = None
