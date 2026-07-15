import uuid
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import String, Integer, Float, DateTime, ForeignKey, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.db.base import Base
from app.db.models.custom_types import GUID

class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=uuid.uuid4)
    analysis_id: Mapped[uuid.UUID] = mapped_column(GUID, ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False, index=True)
    
    final_risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(50), nullable=False)
    
    # Track model configurations weights used
    ml_weight: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    indicator_weight: Mapped[float] = mapped_column(Float, default=0.3, nullable=False)
    threat_intel_weight: Mapped[float] = mapped_column(Float, default=0.2, nullable=False)
    
    scoring_version: Mapped[str] = mapped_column(String(50), default="1.0", nullable=False)
    explanation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), 
        default=lambda: datetime.now(timezone.utc), 
        nullable=False
    )

    # Relationships
    analysis: Mapped["Analysis"] = relationship(back_populates="risk_assessments")
