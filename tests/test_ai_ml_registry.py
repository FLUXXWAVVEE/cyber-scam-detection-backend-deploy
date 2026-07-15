import pytest
import json
from app.services.ai.ml.registry import ModelRegistry, ModelMetadata
from app.services.ai.ml.dataset.loader import DatasetLoader
from app.services.ai.ml.dataset.validator import validate_dataset
from app.services.ai.ml.dataset.splitter import split_dataset
from app.services.ai.ml.dataset.metadata import generate_dataset_metadata
from app.services.ai.ml.trainer import ModelTrainerPipeline, PipelineEvaluationMetrics
from app.core.config import settings

def test_ml_registry_model_unavailable():
    registry = ModelRegistry()
    assert registry.is_model_available() is False
    pred, conf = registry.predict_scam({"caps_ratio": 0.5})
    assert pred is None
    assert conf is None

def test_ml_registry_model_available(monkeypatch):
    monkeypatch.setattr(settings, "ML_ENABLED", True)
    registry = ModelRegistry()
    
    metadata = ModelMetadata(
        version="1.0.0",
        framework="sklearn",
        trained_at="2026-07-11",
        dataset_version="v1",
        metrics={"f1": 0.95},
        file_hash="dummy-hash",
        threshold=0.5
    )
    
    registry.register_model(model="dummy-model", metadata=metadata)
    assert registry.is_model_available() is True
    
    pred, conf = registry.predict_scam({"scam_keyword_ratio": 0.8})
    assert pred == "scam"
    assert conf == 80

def test_dataset_loader_and_splitter():
    loader = DatasetLoader()
    raw = json.dumps([
        {"text": "Win free cash now!", "channel": "sms", "label": "scam"},
        {"text": "Hello, how are you?", "channel": "sms", "label": "safe"},
        {"text": "Locked bank account verification link", "channel": "whatsapp", "label": "scam"},
        {"text": "Normal work email attachment", "channel": "email", "label": "safe"},
    ])
    
    records = loader.load_from_json_string(raw)
    assert len(records) == 4
    
    is_valid, errors = validate_dataset(records)
    assert is_valid is True
    
    train, val, test = split_dataset(records, train_ratio=0.5, val_ratio=0.25, test_ratio=0.25)
    # Checks train val test lists splits
    assert len(train) >= 1
    assert len(val) >= 0
    assert len(test) >= 1

def test_metrics_evaluation():
    evaluator = PipelineEvaluationMetrics()
    y_true = [1, 0, 1, 1, 0]
    y_pred = [1, 0, 0, 1, 0]
    
    metrics = evaluator.evaluate(y_true, y_pred)
    assert metrics["accuracy"] == 0.8
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 2/3
    assert metrics["f1_score"] > 0.0
