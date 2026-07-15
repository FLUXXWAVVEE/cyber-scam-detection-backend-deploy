import uuid
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import String, Float, DateTime
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base
from app.db.models.custom_types import GUID

class ModelRegistry(Base):
    __tablename__ = "model_registry"

    id: Mapped[uuid.UUID] = mapped_column(GUID, primary_key=True, default=uuid.uuid4)
    model_name: Mapped[str] = mapped_column(String(100), nullable=False)
    model_version: Mapped[str] = mapped_column(String(50), nullable=False, unique=True, index=True)
    algorithm: Mapped[str] = mapped_column(String(100), nullable=False) # e.g. logistic_regression
    vectorizer_type: Mapped[Optional[str]] = mapped_column(String(100), nullable=True) # e.g. tfidf
    artifact_uri: Mapped[str] = mapped_column(String(500), nullable=False) # storage location of serialized artifact
    
    training_dataset_version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    
    # Validation metrics computed during offline evaluation
    precision_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    recall_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    f1_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    roc_auc: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    
    status: Mapped[str] = mapped_column(String(50), default="candidate", nullable=False) # candidate, evaluated, active, retired
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), 
        default=lambda: datetime.now(timezone.utc), 
        nullable=False
    )
    activated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    reconciliation_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True) # Extension point
