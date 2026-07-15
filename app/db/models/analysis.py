import uuid
from datetime import datetime, timezone
from typing import List, Optional
from sqlalchemy import String, Integer, Boolean, DateTime, ForeignKey, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.db.base import Base
from app.db.models.custom_types import GUID

class Analysis(Base):
    __tablename__ = "analyses"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(GUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    request_id: Mapped[Optional[uuid.UUID]] = mapped_column(GUID, nullable=True, index=True)
    input_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    
    # Authoritative scoring outcomes (nullable in foundation phase)
    prediction: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    risk_level: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    risk_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    
    # Intermediate scores (nullable)
    ml_confidence: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    indicator_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    threat_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    ocr_confidence: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    
    summary: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)
    is_mock: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Phase 3 — Runtime Inference fields
    prediction_domain: Mapped[Optional[str]] = mapped_column(String(100), nullable=True, index=True)
    model_version: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    experiment_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    qr_payload: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # JSON-serialised list/dict fields (stored as text for SQLite/PostgreSQL compatibility)
    reasons_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    risk_contributors_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    weights_used_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    recommendations_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), 
        default=lambda: datetime.now(timezone.utc), 
        nullable=False,
        index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), 
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Relationships
    user: Mapped[Optional["User"]] = relationship(back_populates="analyses")
    analysis_input: Mapped["AnalysisInput"] = relationship(back_populates="analysis", uselist=False, cascade="all, delete-orphan")
    component_statuses: Mapped[List["AnalysisComponentStatus"]] = relationship(back_populates="analysis", cascade="all, delete-orphan")
    scam_indicators: Mapped[List["ScamIndicator"]] = relationship(back_populates="analysis", cascade="all, delete-orphan")
    extracted_urls: Mapped[List["ExtractedUrl"]] = relationship(back_populates="analysis", cascade="all, delete-orphan")
    threat_intelligence_results: Mapped[List["ThreatIntelligenceResult"]] = relationship(back_populates="analysis", cascade="all, delete-orphan")
    risk_assessments: Mapped[List["RiskAssessment"]] = relationship(back_populates="analysis", cascade="all, delete-orphan")
    feedback_entries: Mapped[List["Feedback"]] = relationship(back_populates="analysis", cascade="all, delete-orphan")
