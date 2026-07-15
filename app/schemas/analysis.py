from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator, model_validator
from app.schemas.common import InputType, AnalysisStatus, ComponentStatusState

class TextAnalysisRequest(BaseModel):
    input_type: InputType = Field(description="Format channel: sms, email, or whatsapp")
    content: Optional[str] = Field(default=None, description="Raw content for SMS/WhatsApp inputs")
    sender: Optional[str] = Field(default=None, description="Sender email or WhatsApp handle")
    subject: Optional[str] = Field(default=None, description="Email subject line")
    body: Optional[str] = Field(default=None, description="Email body content")

    @field_validator("content", "body")
    @classmethod
    def reject_whitespace_only(cls, val: Optional[str]) -> Optional[str]:
        if val is not None and not val.strip():
            raise ValueError("Content or body cannot consist of whitespace only.")
        return val

    @model_validator(mode="after")
    def validate_content_presence(self) -> "TextAnalysisRequest":
        if self.input_type == InputType.SCREENSHOT:
            raise ValueError("Screenshot input type is not supported on the text endpoint. Use the screenshot route.")
            
        if self.input_type == InputType.SMS:
            if not self.content:
                raise ValueError("The 'content' field is required for SMS submissions.")
            # SMS Character count limits
            if len(self.content.strip()) < 10:
                raise ValueError("SMS content must be at least 10 characters.")
            if len(self.content.strip()) > 5000:
                raise ValueError("SMS content cannot exceed 5000 characters.")
                
        elif self.input_type == InputType.WHATSAPP:
            if not self.content:
                raise ValueError("The 'content' field is required for WhatsApp submissions.")
            # WhatsApp limits
            if len(self.content.strip()) < 10:
                raise ValueError("WhatsApp content must be at least 10 characters.")
            if len(self.content.strip()) > 5000:
                raise ValueError("WhatsApp content cannot exceed 5000 characters.")
                
        elif self.input_type == InputType.EMAIL:
            if not self.body:
                raise ValueError("The 'body' field is required for Email submissions.")
            # Email limits
            if len(self.body.strip()) < 15:
                raise ValueError("Email body content must be at least 15 characters.")
            if len(self.body.strip()) > 8000:
                raise ValueError("Email body content cannot exceed 8000 characters.")
                
        return self

class IndicatorMatch(BaseModel):
    type: str = Field(description="Code representing indicator category, e.g. urgency")
    label: str = Field(description="Readable name of indicator")
    severity: str = Field(description="Low, Medium, or High severity rating")
    evidence: str = Field(description="Extracted matching text snippets")

class ThreatProviderDetail(BaseModel):
    status: ComponentStatusState = Field(description="State of individual reputation provider check")
    details: Optional[Any] = Field(default=None, description="Detailed JSON attributes if query succeeded")

class ThreatUrlDetail(BaseModel):
    url: str = Field(description="Parsed link domain")
    domain_age_days: Optional[int] = Field(default=None, description="WHOIS registration age")
    virustotal_malicious_count: Optional[int] = Field(default=None, description="Positive engine flags count")
    whois_status: Optional[str] = Field(default=None, description="Registration warning flag classification")

class ThreatIntelReport(BaseModel):
    status: ComponentStatusState = Field(description="Aggregate threat component status")
    providers: Dict[str, ThreatProviderDetail] = Field(default_factory=dict, description="Status mapping per security engine")
    urls: List[ThreatUrlDetail] = Field(default_factory=list, description="List of scanned domains")

class AnalysisResponse(BaseModel):
    analysis_id: str = Field(description="UUID identifying the analysis transaction")
    request_id: str = Field(description="Request tracing ID")
    status: AnalysisStatus = Field(description="State of pipeline completion")
    input_type: InputType = Field(description="Channel format submitted")
    user_id: Optional[str] = Field(default=None, description="Owner user UUID")
    
    # Authoritative scoring elements (nullable during unimplemented phase)
    prediction: Optional[str] = Field(default=None, description="Authoritative classification prediction: scam or safe")
    risk_level: Optional[str] = Field(default=None, description="Authoritative risk category: low, medium, high")
    risk_score: Optional[int] = Field(default=None, description="Final score computed on the backend (0-100)")
    
    # Internal component scores (nullable)
    ml_confidence: Optional[int] = Field(default=None, description="Model prediction confidence score")
    indicator_score: Optional[int] = Field(default=None, description="Score contribution from matched language cues")
    threat_score: Optional[int] = Field(default=None, description="Score contribution from VirusTotal/WHOIS records")
    
    # Narrative and breakdowns (safe defaults)
    summary: str = Field(default="No indicators detected.", description="Plain language risk summary statement")
    indicators: List[IndicatorMatch] = Field(default_factory=list)
    threat_intelligence: ThreatIntelReport = Field(default_factory=lambda: ThreatIntelReport(status=ComponentStatusState.UNAVAILABLE))
    
    # OCR attributes
    extracted_text: Optional[str] = Field(default=None, description="OCR text extracted from screenshot scans")
    ocr_confidence: Optional[int] = Field(default=None, description="Quality indicator of image text scanning")
    
    # Recommendations
    recommendations: List[str] = Field(default_factory=list, description="Dynamic safe next action items")
    warnings: List[str] = Field(default_factory=list, description="Analysis warnings (e.g. timeout notices)")
    
    # Components status dictionary
    component_statuses: Dict[str, ComponentStatusState] = Field(default_factory=dict, description="Component status mapping")
    
    # Audit and explanation fields
    prediction_domain: Optional[str] = Field(default=None, description="Routed threat prediction domain")
    qr_payload: Optional[str] = Field(default=None, description="Decoded payload of QR code if present")
    model_version: Optional[str] = Field(default=None, description="Active model version tag")
    experiment_id: Optional[str] = Field(default=None, description="Trained experiment ID run")
    reasons: List[str] = Field(default_factory=list, description="Structured human-readable explanation triggers")
    risk_contributors: List[str] = Field(default_factory=list, description="List of components contributing to combined risk")
    weights_used: Dict[str, float] = Field(default_factory=dict, description="Component weights applied during fusion")
    
    created_at: datetime = Field(default_factory=datetime.utcnow, description="Creation timestamp")
    is_mock: bool = Field(default=False, description="Flag indicating mockup mock validation data (for tests/development)")

class ScanTextRequest(BaseModel):
    content: str = Field(..., description="Plain text message content to scan")
    sender: Optional[str] = Field(default=None, description="Sender email or WhatsApp handle")
    subject: Optional[str] = Field(default=None, description="Email subject line if relevant")

    @field_validator("content")
    @classmethod
    def reject_whitespace_only(cls, val: str) -> str:
        if not val or not val.strip():
            raise ValueError("Content cannot consist of whitespace only.")
        return val

class ScanUrlRequest(BaseModel):
    url: str = Field(..., description="Target URL link to check")

    @field_validator("url")
    @classmethod
    def reject_whitespace_only(cls, val: str) -> str:
        if not val or not val.strip():
            raise ValueError("URL cannot consist of whitespace only.")
        return val
