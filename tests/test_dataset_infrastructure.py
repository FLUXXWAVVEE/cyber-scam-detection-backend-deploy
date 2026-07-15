import os
import json
import tempfile
import pytest
from app.services.ai.ml.dataset.manifest import DatasetManifest
from app.services.ai.ml.dataset.loaders import CSVLoader, JSONLoader, ARFFLoader, TXTLoader
from app.services.ai.ml.dataset.label_mapper import LabelMapper
from app.services.ai.ml.dataset.validator import DatasetValidator
from app.services.ai.ml.dataset.cleaner import DatasetCleaner
from app.services.ai.ml.dataset.grouping import DatasetGroupManager
from app.services.ai.ml.dataset.fingerprint import DatasetFingerprinter
from app.services.ai.ml.dataset.leakage import DataLeakageDetector
from app.services.ai.ml.feature_store.manager import FeatureStoreManager
from app.services.ai.ml.registry import ModelRegistry
from app.services.ai.ml.training.runner import TrainingRunner

def test_label_mapper():
    mapper = LabelMapper()
    assert mapper.map_label("spam") == "scam"
    assert mapper.map_label("legitimate") == "safe"
    assert mapper.map_label("1") == "scam"
    assert mapper.map_label(0) == "safe"
    assert mapper.map_label(None) == "safe"

def test_csv_json_txt_loaders():
    with tempfile.TemporaryDirectory() as tmpdir:
        # 1. Mock CSV
        csv_file = os.path.join(tmpdir, "test.csv")
        with open(csv_file, "w", encoding="utf-8") as f:
            f.write("col_text,col_lbl\nUrgent prizes,spam\nHello friend,ham\n")
            
        csv_loader = CSVLoader()
        records = csv_loader.load(csv_file, "col_text", "col_lbl")
        assert len(records) == 2
        assert records[0]["raw_text"] == "Urgent prizes"
        assert records[0]["raw_label"] == "spam"
        
        # 2. Mock JSON
        json_file = os.path.join(tmpdir, "test.json")
        with open(json_file, "w", encoding="utf-8") as f:
            json.dump([
                {"text": "Win money", "label": "spam"},
                {"text": "Hi", "label": "ham"}
            ], f)
            
        json_loader = JSONLoader()
        records = json_loader.load(json_file, "text", "label")
        assert len(records) == 2
        assert records[0]["raw_text"] == "Win money"
        
        # 3. Mock TXT
        txt_file = os.path.join(tmpdir, "test.txt")
        with open(txt_file, "w", encoding="utf-8") as f:
            f.write("spam\tWin tickets\nham\tHey there\n")
            
        txt_loader = TXTLoader()
        records = txt_loader.load(txt_file, "text", "label")
        assert len(records) == 2
        assert records[0]["raw_text"] == "Win tickets"
        assert records[0]["raw_label"] == "spam"

def test_arff_loader():
    with tempfile.TemporaryDirectory() as tmpdir:
        arff_file = os.path.join(tmpdir, "test.arff")
        with open(arff_file, "w", encoding="utf-8") as f:
            f.write("""@relation test
@attribute text string
@attribute class {ham,spam}
@data
'Win prizes now!',spam
'Hello world',ham
""")
        loader = ARFFLoader()
        records = loader.load(arff_file, "text", "class")
        assert len(records) == 2
        assert records[0]["raw_text"] == "Win prizes now!"
        assert records[0]["raw_label"] == "spam"

def test_dataset_validator_and_cleaner():
    records = [
        {"raw_text": "Win cash", "raw_label": "spam"},
        {"raw_text": "Win cash", "raw_label": "spam"},  # Duplicate
        {"raw_text": None, "raw_label": "spam"},        # Missing text
        {"raw_text": "Hello", "raw_label": "ham"}
    ]
    with tempfile.TemporaryDirectory() as tmpdir:
        validator = DatasetValidator()
        is_valid, report = validator.validate_records(records, "test_dataset", tmpdir)
        assert not is_valid  # fails due to missing text entry
        assert report["duplicate_count"] == 1
        assert report["missing_text_count"] == 1
        
        cleaner = DatasetCleaner()
        cleaned = cleaner.clean_records(records, "test_dataset", tmpdir)
        assert len(cleaned) == 2  # duplicate and missing dropped
        assert cleaned[0]["text"] == "win cash"
        assert cleaned[0]["label"] == "scam"

def test_dataset_grouping():
    manifests = [
        DatasetManifest("D1", "", "", "1.0", True, "TEXT_SCAM", "t", "l"),
        DatasetManifest("D2", "", "", "1.0", True, "TEXT_SCAM", "t", "l")
    ]
    mgr = DatasetGroupManager()
    assert mgr.verify_group_compatibility("TEXT_SCAM", manifests) is True
    
    incompatible = manifests + [DatasetManifest("D3", "", "", "1.0", True, "URL_PHISHING", "t", "l")]
    assert mgr.verify_group_compatibility("TEXT_SCAM", incompatible) is False

def test_data_leakage_detector():
    detector = DataLeakageDetector()
    train = [{"text": "Hello world", "label": "safe"}]
    val = [{"text": "Hello world", "label": "safe"}]
    test = [{"text": "Hi", "label": "safe"}]
    
    with pytest.raises(ValueError, match="Data Leakage Verification Failed"):
        detector.detect_leakage(train, val, test)

def test_dataset_fingerprinter():
    with tempfile.TemporaryDirectory() as tmpdir:
        file_path = os.path.join(tmpdir, "merged.json")
        records = [{"text": "Hello", "label": "safe"}]
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(records, f)
            
        printer = DatasetFingerprinter()
        fingerprint = printer.generate_fingerprint(file_path, records, "test_merged", reports_dir=tmpdir)
        assert fingerprint["rows_count"] == 1
        assert "sha256_hash" in fingerprint

def test_feature_store():
    with tempfile.TemporaryDirectory() as tmpdir:
        records = [
            {"text": "Urgent verification lock alert.", "label": "scam", "channel": "sms"},
            {"text": "Hello generic message body.", "label": "safe", "channel": "sms"}
        ]
        mgr = FeatureStoreManager(tmpdir)
        features = mgr.get_or_create_features(records, "test_hash_val")
        assert len(features) == 2
        assert "char_count" in features[0]
        assert features[0]["label"] == "scam"
        
        # Verify cache path exists
        cache_file = os.path.join(tmpdir, "features_test_hash_val.json")
        assert os.path.exists(cache_file)

def test_registry_validation():
    with tempfile.TemporaryDirectory() as tmpdir:
        registry_file = os.path.join(tmpdir, "registry.json")
        # Save initial empty list
        with open(registry_file, "w", encoding="utf-8") as f:
            json.dump([
                {
                    "version": "1.0.0",
                    "framework": "sklearn",
                    "trained_at": "now",
                    "dataset_version": "v1",
                    "metrics": {},
                    "file_hash": "hash",
                    "threshold": 0.5,
                    "status": "active",
                    "lifecycle_state": "trained",
                    "experiment_id": "run_001"
                }
            ], f)
            
        registry = ModelRegistry(registry_file)
        
        # Validation checks
        with pytest.raises(ValueError, match="Model version '1.0.0' already exists"):
            registry.validate_registry_before_training(
                new_model_version="1.0.0",
                new_dataset_version="v2",
                new_experiment_id="run_002",
                framework="sklearn"
            )
            
        with pytest.raises(ValueError, match="Experiment ID 'run_001' already exists"):
            registry.validate_registry_before_training(
                new_model_version="1.0.1",
                new_dataset_version="v2",
                new_experiment_id="run_001",
                framework="sklearn"
            )

def test_pipeline_runner_training_not_configured(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create folder structure
        raw_dir = os.path.join(tmpdir, "raw", "sms_spam")
        os.makedirs(raw_dir)
        
        # Write dataset file
        csv_file = os.path.join(raw_dir, "sms.csv")
        with open(csv_file, "w", encoding="utf-8") as f:
            f.write("text,label\nUrgent win prize money,spam\nHello how are you,ham\n")
            
        # Write manifest file
        manifest_file = os.path.join(raw_dir, "manifest.yaml")
        with open(manifest_file, "w", encoding="utf-8") as f:
            f.write("""name: "SMS Spam"
description: "Test SMS Spam"
source: "kaggle"
version: "1.0.0"
enabled: true
dataset_type: "TEXT_SCAM"
text_column: "text"
label_column: "label"
""")
        
        runner = TrainingRunner(base_dir=tmpdir, models_dir=os.path.join(tmpdir, "models"))
        
        # Run without training strategy (training_not_configured)
        config = {
            "dataset_group": "TEXT_SCAM",
            "train_split": 0.5,
            "val_split": 0.25,
            "test_split": 0.25,
            "training_strategy": None
        }
        res = runner.run_pipeline(config)
        assert res["status"] == "training_not_configured"
        assert res["dataset_version"] == "v1"
        assert res["records_processed"] == 2
        assert os.path.exists(os.path.join(tmpdir, "merged", "final_training_dataset.json"))
        
        # Mock sklearn strategy to throw ImportError to match expectations of missing packages
        from app.services.ai.ml.training.sklearn_strategy import SklearnTrainingStrategy
        def mock_train(*args, **kwargs):
            raise ImportError("Scikit-Learn and Numpy libraries are required to run SklearnTrainingStrategy. Please run: pip install numpy scikit-learn matplotlib")
        monkeypatch.setattr(SklearnTrainingStrategy, "train", mock_train)
        
        # Run with 'sklearn' strategy and expect ImportError due to missing library in test env
        config["training_strategy"] = "sklearn"
        config["model_version"] = "1.0.1"
        config["experiment_id"] = "run_002"
        with pytest.raises(ImportError, match="Scikit-Learn and Numpy libraries are required"):
            runner.run_pipeline(config)
            
        # Run with 'pytorch' strategy and expect ImportError due to missing library in test env
        config["training_strategy"] = "pytorch"
        with pytest.raises(ImportError, match="PyTorch library is required"):
            runner.run_pipeline(config)
