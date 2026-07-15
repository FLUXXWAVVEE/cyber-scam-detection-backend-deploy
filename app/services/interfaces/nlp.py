import abc
from typing import Any

class NLPServiceInterface(abc.ABC):
    """Abstract interface defining future spaCy language token processing tasks."""
    
    @abc.abstractmethod
    def preprocess_text(self, text: str) -> Any:
        """Parses raw text and returns normalized features/tokens/embeddings."""
        pass
