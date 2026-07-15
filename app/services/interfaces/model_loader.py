import abc
from typing import Any

class ModelLoaderInterface(abc.ABC):
    """Abstract interface defining custom ML framework model loaders."""
    
    @abc.abstractmethod
    def load_model(self, model_path: str) -> Any:
        """Loads a serialized model structure from disk.
        
        Args:
            model_path: File system absolute or relative path.
            
        Returns:
            The loaded model instance.
        """
        pass
