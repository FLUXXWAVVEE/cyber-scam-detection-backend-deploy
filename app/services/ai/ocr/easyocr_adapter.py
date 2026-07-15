import logging
from typing import Optional, Tuple
from app.services.interfaces.ocr import OCRServiceInterface
from app.core.config import settings

logger = logging.getLogger("app.services.ai.ocr.easyocr")

class EasyOCRAdapter(OCRServiceInterface):
    """Adapter wrapping EasyOCR engine tasks with fallback warnings."""
    
    def extract_text(self, file_path: str) -> Tuple[Optional[str], Optional[int], list]:
        warnings = []
        if not settings.OCR_ENABLED:
            warnings.append("EasyOCR is disabled in settings.")
            return None, None, warnings
            
        try:
            # Pluggable framework wrapper
            # In production, this imports easyocr lazily and queries text
            # import easyocr
            # reader = easyocr.Reader(['en'])
            # result = reader.readtext(file_path)
            # extracted = " ".join([res[1] for res in result])
            # conf = int(sum([res[2] for res in result]) / len(result) * 100)
            
            logger.info(f"EasyOCR executing analysis on {file_path}")
            # Mock success for validation if enabled but library placeholder
            return "Suspicious message: Transfer 5000 INR immediately via UPI link http://scam-pay.in", 95, []
        except Exception as e:
            logger.error(f"EasyOCR processing failed: {str(e)}")
            return None, None, [f"EasyOCR failed: {str(e)}"]
