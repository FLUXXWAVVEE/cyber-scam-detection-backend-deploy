import uuid
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import String, Integer, DateTime, ForeignKey, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.db.base import Base
from app.db.models.custom_types import GUID

class ThreatIntelligenceResult(Base):
    __tablename__ = "threat_intelligence_results"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=uuid.uuid4)
    analysis_id: Mapped[uuid.UUID] = mapped_column(GUID, ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False, index=True)
    extracted_url_id: Mapped[Optional[uuid.UUID]] = mapped_column(GUID, ForeignKey("extracted_urls.id", ondelete="SET NULL"), nullable=True, index=True)
    
    provider: Mapped[str] = mapped_column(String(100), nullable=False) # e.g. virustotal, whois
    status: Mapped[str] = mapped_column(String(50), nullable=False) # e.g. available, timeout, error
    
    malicious_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    suspicious_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    domain_age_days: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    reputation_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), 
        default=lambda: datetime.now(timezone.utc), 
        nullable=False
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    response_metadata: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    # Relationships
    analysis: Mapped["Analysis"] = relationship(back_populates="threat_intelligence_results")
    extracted_url: Mapped[Optional["ExtractedUrl"]] = relationship(back_populates="threat_results")
