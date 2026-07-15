import abc
from typing import Optional, Tuple

class OCRServiceInterface(abc.ABC):
    """Abstract interface defining future EasyOCR extraction tasks."""
    
    @abc.abstractmethod
    def extract_text(self, file_path: str) -> Tuple[Optional[str], Optional[int], list]:
        """Extracts text content from screenshots.
        Returns:
            Tuple[extracted_text, ocr_confidence, list_of_warnings]
        """
        pass
