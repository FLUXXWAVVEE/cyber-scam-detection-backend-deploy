import abc
from typing import List, Dict, Any

class TrainingStrategyInterface(abc.ABC):
    """Abstract interface defining required hooks for ML framework training execution strategies."""
    
    @abc.abstractmethod
    def train(
        self,
        train_features: List[Dict[str, Any]],
        val_features: List[Dict[str, Any]],
        config: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Runs model training and return evaluation metrics mapping.
        
        Args:
            train_features: Processed training features.
            val_features: Processed validation features.
            config: Centralized training configuration params.
            
        Returns:
            Dict containing:
                "model_bytes": serialized trained model object or None.
                "metrics": Dict of scores (accuracy, precision, recall, f1, roc_auc).
                "feature_importance": Dict mapping feature key to importances scores.
        """
        pass
