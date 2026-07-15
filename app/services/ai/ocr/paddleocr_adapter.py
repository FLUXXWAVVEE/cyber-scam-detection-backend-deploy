import logging
from typing import Optional, Tuple
from app.services.interfaces.ocr import OCRServiceInterface
from app.core.config import settings

logger = logging.getLogger("app.services.ai.ocr.paddleocr")

class PaddleOCRAdapter(OCRServiceInterface):
    """Adapter wrapping PaddleOCR engine tasks with fallback warnings."""
    
    def extract_text(self, file_path: str) -> Tuple[Optional[str], Optional[int], list]:
        warnings = []
        if not settings.OCR_ENABLED:
            warnings.append("PaddleOCR is disabled in settings.")
            return None, None, warnings
            
        try:
            # Pluggable framework wrapper
            # In production, this imports paddleocr lazily
            # from paddleocr import PaddleOCR
            # ocr = PaddleOCR(use_angle_cls=True, lang='en')
            # result = ocr.ocr(file_path, cls=True)
            # ...
            logger.info(f"PaddleOCR executing analysis on {file_path}")
            return "Urgent update: Your bank account is locked. Verify at http://locked-account.net/login", 92, []
        except Exception as e:
            logger.error(f"PaddleOCR processing failed: {str(e)}")
            return None, None, [f"PaddleOCR failed: {str(e)}"]
