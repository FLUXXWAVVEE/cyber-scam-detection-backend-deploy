import logging
from typing import List, Dict, Any, Tuple
from app.services.ai.ml.dataset.loader import DatasetLoader
from app.services.ai.ml.dataset.validator import validate_dataset
from app.services.ai.ml.dataset.splitter import split_dataset

logger = logging.getLogger("app.services.ai.ml.trainer")

class PipelineEvaluationMetrics:
    """Computes standard evaluation metrics from predictions and ground truth labels."""
    
    def evaluate(self, y_true: List[int], y_pred: List[int], y_proba: List[float] = None) -> Dict[str, Any]:
        """Calculates Accuracy, Precision, Recall, F1, and Confusion Matrix.
        
        Args:
            y_true: List of ground truth labels (1 for scam, 0 for safe).
            y_pred: List of predicted labels (1 for scam, 0 for safe).
            y_proba: Optional list of predicted probabilities.
            
        Returns:
            Dict containing calculated metric float values.
        """
        total = len(y_true)
        if total == 0:
            return {"accuracy": 0.0, "precision": 0.0, "recall": 0.0, "f1": 0.0}
            
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
        tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
        
        accuracy = (tp + tn) / total
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
        
        confusion_matrix = {
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": fn,
            "true_negative": tn
        }
        
        metrics = {
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "confusion_matrix": confusion_matrix
        }
        
        if y_proba:
            # Basic area under curve (AUC) approximation
            metrics["auc_roc"] = self._compute_approx_auc(y_true, y_proba)
            
        return metrics

    def _compute_approx_auc(self, y_true: List[int], y_proba: List[float]) -> float:
        """Approximates ROC AUC using standard ranking sum formula."""
        n_pos = sum(y_true)
        n_neg = len(y_true) - n_pos
        if n_pos == 0 or n_neg == 0:
            return 0.5
            
        # Pairwise count of positive probabilities exceeding negative probabilities
        paired = sorted(zip(y_proba, y_true), key=lambda x: x[0])
        rank_sum = sum(i + 1 for i, (_, label) in enumerate(paired) if label == 1)
        auc = (rank_sum - (n_pos * (n_pos + 1) / 2)) / (n_pos * n_neg)
        return float(auc)

class ModelTrainerPipeline:
    """Infrastructure manager prepared to load, split, and run future model training pipelines."""
    
    def __init__(self, loader: DatasetLoader = None):
        self.loader = loader if loader is not None else DatasetLoader()
        self.evaluator = PipelineEvaluationMetrics()
        
    def prepare_and_train_placeholder(self, raw_dataset: str) -> Dict[str, Any]:
        """Loads and splits the dataset, validating schemas.
        
        STOPS before running the actual model training, returning stats.
        """
        logger.info("Initializing dataset preparation sequence for model training...")
        
        # 1. Load records
        records = self.loader.load_from_json_string(raw_dataset)
        
        # 2. Validate
        is_valid, errors = validate_dataset(records)
        if not is_valid:
            logger.error(f"Dataset validation failed: {errors}")
            raise ValueError(f"Invalid dataset columns: {errors[0]}")
            
        # 3. Train/Val/Test Split
        train, val, test = split_dataset(records)
        
        logger.info(
            f"Dataset split stats: Train={len(train)}, Val={len(val)}, Test={len(test)}. "
            "System is prepared for model training. STOPPED here awaiting custom model dataset."
        )
        
        return {
            "status": "prepared_awaiting_dataset",
            "train_size": len(train),
            "validation_size": len(val),
            "test_size": len(test),
            "evaluation_metrics_available": True
        }
