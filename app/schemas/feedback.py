from typing import List, Optional, Literal
from pydantic import BaseModel, Field

class FeedbackRequest(BaseModel):
    analysis_id: str = Field(description="UUID target scan identifier")
    helpful: bool = Field(description="User feedback helpfulness rating")
    incorrect_prediction: Optional[bool] = Field(default=None, description="Flags if model prediction is perceived incorrect")
    issues: List[str] = Field(default_factory=list, description="Array of matching issue codes")
    comments: Optional[str] = Field(default=None, description="Optional extra text feedback details")
    expected_label: Optional[Literal["scam", "safe"]] = Field(default=None, description="The user's expected label (safe or scam)")
