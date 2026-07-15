import logging
from typing import List, Dict, Any
from sqlalchemy.orm import Session
from app.db.models.feedback import Feedback
from app.db.models.analysis import Analysis

logger = logging.getLogger("app.services.ai.feedback.queue")

class FeedbackDatasetQueue:
    """Manages harvesting user feedback, queuing misclassifications into dataset training records."""
    
    def __init__(self, db: Session):
        self.db = db
        
    def get_dataset_expansion_records(self) -> List[Dict[str, Any]]:
        """Queries incorrect predictions feedback and converts them to canonical training records.
        
        Returns:
            List of dicts formatted as: {'text': ..., 'channel': ..., 'label': ...}
        """
        logger.info("Harvesting user feedback records for dataset expansion...")
        
        # Query feedback entries marked with incorrect predictions
        feedback_entries = (
            self.db.query(Feedback)
            .filter(Feedback.incorrect_prediction == True)
            .all()
        )
        
        records = []
        for entry in feedback_entries:
            analysis_rec = entry.analysis
            if not analysis_rec:
                continue
                
            # Determine correct text content
            text_content = analysis_rec.extracted_text
            if not text_content and analysis_rec.inputs:
                # Fallback to direct text input
                text_content = analysis_rec.inputs.content or analysis_rec.inputs.body
                
            if not text_content:
                continue
                
            # The corrected training label should be the user's expected label
            expected = entry.expected_label
            if not expected or expected not in ("scam", "safe"):
                # Fallback: invert prediction if expected is not explicitly provided
                pred = analysis_rec.prediction
                expected = "safe" if pred == "scam" else "scam"
                
            records.append({
                "text": text_content,
                "channel": analysis_rec.input_type.value,
                "label": expected
            })
            
        logger.info(f"Successfully compiled {len(records)} training expansion records from user feedback.")
        return records
