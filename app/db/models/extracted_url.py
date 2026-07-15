import uuid
from datetime import datetime, timezone
from typing import Optional, List
from sqlalchemy import String, DateTime, ForeignKey, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.db.base import Base
from app.db.models.custom_types import GUID

class ExtractedUrl(Base):
    __tablename__ = "extracted_urls"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=uuid.uuid4)
    analysis_id: Mapped[uuid.UUID] = mapped_column(GUID, ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False, index=True)
    url: Mapped[str] = mapped_column(String(2083), nullable=False) # standard max URL length limit
    normalized_url: Mapped[Optional[str]] = mapped_column(String(2083), nullable=True)
    domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    scheme: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    
    # Store coordinates or token indexes
    position_metadata: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), 
        default=lambda: datetime.now(timezone.utc), 
        nullable=False
    )

    # Relationships
    analysis: Mapped["Analysis"] = relationship(back_populates="extracted_urls")
    threat_results: Mapped[List["ThreatIntelligenceResult"]] = relationship(back_populates="extracted_url", cascade="all, delete-orphan")
    reconciliation_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True) # Extension point
