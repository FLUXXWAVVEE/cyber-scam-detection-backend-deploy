import logging
import math
from typing import Optional

logger = logging.getLogger("app.services.ai.ml.calibration")

class ProbabilityCalibration:
    """Supports temperature scaling or Platt scaling transformations for post-inference scores."""
    
    def __init__(self, method: str = "temperature_scaling", parameter: float = 1.0):
        self.method = method
        self.parameter = parameter  # e.g., temperature value T or Platt sigmoid scaling weights
        
    def calibrate(self, raw_score: int) -> int:
        """Applies calibration transformations on raw ML prediction scores (0-100).
        
        Args:
            raw_score: The raw probability score returned by the model.
            
        Returns:
            Calibrated score (0-100).
        """
        if raw_score is None:
            return None
            
        # Convert to probability float
        p = raw_score / 100.0
        
        # Prevent log(0) boundaries
        p = max(0.0001, min(0.9999, p))
        
        if self.method == "temperature_scaling":
            # Apply logit temperature scale: p_calib = sigmoid(logit(p) / T)
            logit = math.log(p / (1.0 - p))
            calib_logit = logit / self.parameter
            p_calib = 1.0 / (1.0 + math.exp(-calib_logit))
            calib_score = int(p_calib * 100)
            logger.debug(f"Temperature scaled score from {raw_score} to {calib_score} using T={self.parameter}")
            return calib_score
            
        elif self.method == "platt_scaling":
            # Simple Platt scaling placeholder mapping
            return raw_score
            
        return raw_score
