import os
import json
import zipfile
import tempfile
import pytest
from app.services.ai.ml.dataset.zip_ingest import ZipDatasetIngester
from app.services.ai.ml.dataset.inspector import DatasetInspector
from app.services.ai.ml.dataset.manifest_generator import DatasetManifestGenerator
from app.services.ai.ml.dataset.grouping import DatasetGroupManager
from app.services.ai.ml.training.profile import TrainingProfileManager
from app.services.ai.ml.training.runner import TrainingRunner
from app.services.ai.ml.registry import ModelRegistry

def test_zip_dataset_ingester():
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create a mock zip file
        zip_path = os.path.join(tmpdir, "test_archive.zip")
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("test_file.csv", "col1,col2\nval1,val2\n")
            
        ingester = ZipDatasetIngester(tmpdir)
        res = ingester.process_raw_archives()
        assert res["extracted"] == 1
        assert res["skipped"] == 0
        assert len(res["failures"]) == 0
        
        # Verify extraction
        extracted_folder = os.path.join(tmpdir, "test_archive")
        assert os.path.exists(extracted_folder)
        assert os.path.exists(os.path.join(extracted_folder, "test_file.csv"))
        
        # Run again - should skip (SHA256 recorded in registry)
        res_skip = ingester.process_raw_archives()
        assert res_skip["extracted"] == 0
        assert res_skip["skipped"] == 1

def test_dataset_inspector_csv():
    with tempfile.TemporaryDirectory() as tmpdir:
        csv_path = os.path.join(tmpdir, "sms_data.csv")
        with open(csv_path, "w", encoding="utf-8") as f:
            f.write("message_body,is_spam_label\nUrgent verify account lock!,spam\nHello how are you?,ham\n")
            
        inspector = DatasetInspector(tmpdir)
        report = inspector.inspect_dataset(csv_path, "sms_test")
        assert report["text_column"] == "message_body"
        assert report["label_column"] == "is_spam_label"
        assert report["inferred_dataset_type"] == "SMS_SPAM"
        assert report["encoding"] in ("utf-8", "utf-8-sig")
        assert report["delimiter"] == ","

def test_dataset_manifest_generator():
    with tempfile.TemporaryDirectory() as tmpdir:
        os.makedirs(os.path.join(tmpdir, "raw", "spam_folder"), exist_ok=True)
        csv_path = os.path.join(tmpdir, "raw", "spam_folder", "data.csv")
        with open(csv_path, "w", encoding="utf-8") as f:
            f.write("text_msg,target_class\nWinner claim prize!,1\nHey friend,0\n")
            
        generator = DatasetManifestGenerator(os.path.join(tmpdir, "reports"))
        manifest = generator.generate_or_repair_manifest(csv_path, "spam_folder")
        assert manifest.text_column == "text_msg"
        assert manifest.label_column == "target_class"
        
        # Verify manifest.yaml file exists
        manifest_yaml = os.path.join(tmpdir, "raw", "spam_folder", "manifest.yaml")
        assert os.path.exists(manifest_yaml)
        
        # Manifest repair: change text column in manifest to non-existent, then run generator again to repair it
        with open(manifest_yaml, "r", encoding="utf-8") as f:
            import yaml
            data = yaml.safe_load(f)
        data["text_column"] = "non_existent_column"
        with open(manifest_yaml, "w", encoding="utf-8") as f:
            yaml.dump(data, f)
            
        repaired_manifest = generator.generate_or_repair_manifest(csv_path, "spam_folder")
        assert repaired_manifest.text_column == "text_msg"

def test_training_profile_manager():
    with tempfile.TemporaryDirectory() as tmpdir:
        mgr = TrainingProfileManager(tmpdir)
        mgr.ensure_default_profiles_exist()
        
        assert os.path.exists(os.path.join(tmpdir, "text_scam.json"))
        assert os.path.exists(os.path.join(tmpdir, "url_phishing.json"))
        
        profile = mgr.load_profile("TEXT_SCAM")
        assert "candidate_algorithms" in profile
        assert "random_forest" in profile["candidate_algorithms"]

def test_full_pipeline_multi_model_training():
    with tempfile.TemporaryDirectory() as tmpdir:
        raw_dir = os.path.join(tmpdir, "raw", "sms_spam")
        os.makedirs(raw_dir, exist_ok=True)
        
        csv_path = os.path.join(raw_dir, "sms.csv")
        with open(csv_path, "w", encoding="utf-8") as f:
            f.write("text,label\nUrgent verify prize alert,spam\nHello how are you?,ham\nWinner claim cash prize!,spam\nMeeting at 5pm,ham\n")
            
        runner = TrainingRunner(base_dir=tmpdir, models_dir=os.path.join(tmpdir, "models"))
        
        config = {
            "dataset_group": "TEXT_SCAM",
            "train_split": 0.5,
            "val_split": 0.25,
            "test_split": 0.25,
            "random_seed": 42,
            "training_strategy": "sklearn",
            "candidate_algorithms": ["logistic_regression", "random_forest"],
            "model_version": "1.0.0",
            "experiment_id": "run_001"
        }
        
        # Test full ingestion and training comparison run
        res = runner.run_pipeline(config)
        assert res["status"] == "completed"
        assert res["experiment_id"] == "run_001"
        assert res["dataset_version"] == "v1"
        assert "best_algorithm" in res
        
        # Verify plots and comparison reports saved
        exp_dir = os.path.join(tmpdir, "models", "experiments", "TEXT_SCAM", "run_001")
        assert os.path.exists(os.path.join(exp_dir, "model_comparison.json"))
        assert os.path.exists(os.path.join(exp_dir, "metadata.json"))
        assert os.path.exists(os.path.join(exp_dir, "metrics.json"))
        assert os.path.exists(os.path.join(exp_dir, "best_model_confusion_matrix.png"))
        
        # Verify registry entry is NOT automatically set to production state
        registry_file = os.path.join(tmpdir, "models", "registry.json")
        assert os.path.exists(registry_file)
        with open(registry_file, "r", encoding="utf-8") as f:
            reg_data = json.load(f)
        assert len(reg_data) == 1
        assert reg_data[0]["lifecycle_state"] == "trained"  # NOT production
        
        # Test loading production model fails since no model is production yet
        registry_obj = ModelRegistry(registry_file)
        assert registry_obj.get_metadata() is None
        
        # Manually promote model in registry and test registry loads and predict_scam runs
        reg_data[0]["lifecycle_state"] = "production"
        with open(registry_file, "w", encoding="utf-8") as f:
            json.dump(reg_data, f)
            
        registry_prod = ModelRegistry(registry_file)
        assert registry_prod.get_metadata() is not None
        assert registry_prod.get_metadata().lifecycle_state == "production"
        
        # Run predict_scam
        from app.core.config import settings
        original_ml = settings.ML_ENABLED
        settings.ML_ENABLED = True
        try:
            nlp_features = {"char_count": 25, "token_count": 4}
            pred_label, score = registry_prod.predict_scam(nlp_features)
            assert pred_label in ("scam", "safe")
            assert isinstance(score, int)
        finally:
            settings.ML_ENABLED = original_ml

def test_large_csv_fields_and_malformed_rows(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        csv_path = os.path.join(tmpdir, "large_fields.csv")
        
        # Write CSV with three rows
        with open(csv_path, "w", encoding="utf-8") as f:
            f.write("text,label\n")
            f.write("AAAAA,scam\n")
            f.write("BBBBBBBBBBBBBBBBBBBB,safe\n") # 20 chars
            f.write("CCCCC,safe\n")
            
        from app.services.ai.ml.dataset.loaders import CSVLoader, increase_csv_field_limit
        
        # Mock increase_csv_field_limit to do nothing in this test
        monkeypatch.setattr("app.services.ai.ml.dataset.loaders.increase_csv_field_limit", lambda: None)
        monkeypatch.setattr("app.services.ai.ml.dataset.inspector.increase_csv_field_limit", lambda: None)
        
        # Set a very low limit to trigger csv.Error on the second row (20 chars > 10 chars)
        import csv
        csv.field_size_limit(10)
        
        try:
            loader = CSVLoader()
            records = loader.load(csv_path, "text", "label")
            
            # Should skip the 2nd row (BBBB...) but parse 1st and 3rd successfully
            assert len(records) == 2
            assert records[0]["raw_text"] == "AAAAA"
            assert records[0]["raw_label"] == "scam"
            assert records[1]["raw_text"] == "CCCCC"
            assert records[1]["raw_label"] == "safe"
            
            # Inspect using DatasetInspector
            inspector = DatasetInspector(tmpdir)
            report = inspector.inspect_dataset(csv_path, "large_fields")
            assert report["text_column"] == "text"
            assert report["label_column"] == "label"
        finally:
            # Restore maximum limit
            increase_csv_field_limit()

def test_leakage_detector_prevent_leakage_and_deduplicate():
    from app.services.ai.ml.dataset.leakage import DataLeakageDetector
    import tempfile
    
    detector = DataLeakageDetector()
    
    # 1. Matching records with same labels -> de-duplicate safely
    records = [
        {"text": "Hello world this is a long text to satisfy duplicate character length threshold validation", "label": "scam", "dataset_source": "src1", "record_id": "r1"},
        {"text": "Hello   world this is a long text to satisfy duplicate character length threshold validation", "label": "scam", "dataset_source": "src2", "record_id": "r2"}, # semantic duplicate (extra space)
        {"text": "Clean text that satisfies length requirements for duplicate checking", "label": "safe", "dataset_source": "src1", "record_id": "r3"}
    ]
    
    with tempfile.TemporaryDirectory() as tmpdir:
        deduped, report = detector.prevent_leakage_and_deduplicate(records, tmpdir)
        assert len(deduped) == 2
        assert deduped[0]["text"] == "Hello world this is a long text to satisfy duplicate character length threshold validation"
        assert deduped[1]["text"] == "Clean text that satisfies length requirements for duplicate checking"
        assert report["duplicates_removed"] == 1
        
        # Verify deduplication report exists
        report_file = os.path.join(tmpdir, "validation_deduplication_report.json")
        assert os.path.exists(report_file)
        with open(report_file, "r") as f:
            data = json.load(f)
        assert data["records_before"] == 3
        assert data["records_after"] == 2

def test_leakage_detector_label_conflict():
    from app.services.ai.ml.dataset.leakage import DataLeakageDetector
    import tempfile
    
    detector = DataLeakageDetector()
    
    # 2. Conflicting labels -> raises ValueError and writes leakage report
    records = [
        {"text": "Hello world this is a long text to satisfy duplicate character length threshold validation", "label": "scam", "dataset_source": "src1", "record_id": "r1"},
        {"text": "Hello world this is a long text to satisfy duplicate character length threshold validation", "label": "safe", "dataset_source": "src2", "record_id": "r2"}
    ]
    
    with tempfile.TemporaryDirectory() as tmpdir:
        with pytest.raises(ValueError, match="conflicting labels"):
            detector.prevent_leakage_and_deduplicate(records, tmpdir)
            
        report_file = os.path.join(tmpdir, "detailed_leakage_report.json")
        assert os.path.exists(report_file)
        with open(report_file, "r") as f:
            data = json.load(f)
        assert data["status"] == "unresolved_leakage_conflicts"
        assert data["conflict_count"] == 1
        assert len(data["unresolved_duplicates"]) == 1
        assert data["unresolved_duplicates"][0]["records"][0]["label"] == "scam"
        assert data["unresolved_duplicates"][0]["records"][1]["label"] == "safe"

def test_leakage_detector_partition_conflict():
    from app.services.ai.ml.dataset.leakage import DataLeakageDetector
    import tempfile
    
    detector = DataLeakageDetector()
    
    # 3. Conflicting partitions -> raises ValueError and writes leakage report
    records = [
        {"text": "Hello world this is a long text to satisfy duplicate character length threshold validation", "label": "scam", "dataset_source": "src1", "record_id": "r1", "split": "train"},
        {"text": "Hello world this is a long text to satisfy duplicate character length threshold validation", "label": "scam", "dataset_source": "src2", "record_id": "r2", "split": "val"}
    ]
    
    with tempfile.TemporaryDirectory() as tmpdir:
        with pytest.raises(ValueError, match="pre-assigned splits"):
            detector.prevent_leakage_and_deduplicate(records, tmpdir)
            
        report_file = os.path.join(tmpdir, "detailed_leakage_report.json")
        assert os.path.exists(report_file)
        with open(report_file, "r") as f:
            data = json.load(f)
        assert data["unresolved_duplicates"][0]["records"][0]["partition"] == "train"
        assert data["unresolved_duplicates"][0]["records"][1]["partition"] == "val"
