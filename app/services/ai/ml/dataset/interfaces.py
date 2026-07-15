import abc
from typing import List, Dict, Any

class DatasetLoaderInterface(abc.ABC):
    """Abstract interface defining required methods for custom file-format loaders."""
    
    @abc.abstractmethod
    def load(self, file_path: str, text_col: str, label_col: str) -> List[Dict[str, Any]]:
        """Loads dataset and extracts text and label values mapping keys.
        
        Args:
            file_path: Path to dataset file.
            text_col: Key/Header for text value.
            label_col: Key/Header for label value.
            
        Returns:
            List of parsed raw records.
        """
        pass
