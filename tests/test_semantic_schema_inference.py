import os
import tempfile
import json
import yaml
import pytest
from app.services.ai.ml.dataset.inspector import DatasetInspector
from app.services.ai.ml.dataset.manifest_generator import DatasetManifestGenerator
from app.services.ai.ml.dataset.manifest import load_manifest

def test_semantic_text_column_selection_body_vs_metadata():
    # Multiple candidate columns exist: greeting, signature, footer, subject, body
    raw_rows = [
        {
            "greeting": "Dear customer",
            "subject": "Important update regarding your account",
            "body": "Hello, this is a very long email body containing detailed explanation about payment and bank verification code login OTP instructions.",
            "signature": "Best regards, customer support team",
            "footer": "unsubscribe here, all rights reserved"
        }
    ] * 20  # Repeat to build stable averages
    
    inspector = DatasetInspector(reports_dir=".")
    
    headers = ["greeting", "subject", "body", "signature", "footer"]
    best_col, confidence, method, reports, needs_review = inspector._infer_text_column_semantic(raw_rows, headers)
    
    assert best_col == "body"
    assert confidence > 0.5
    assert not needs_review

def test_subject_preferred_when_body_missing():
    # Only greeting, subject, signature, footer exist (no body)
    raw_rows = [
        {
            "greeting": "Dear user",
            "subject": "Click here to login and update your secure password immediately",
            "signature": "Regards, bank support",
            "footer": "unsubscribe"
        }
    ] * 20
    
    inspector = DatasetInspector(reports_dir=".")
    headers = ["greeting", "subject", "signature", "footer"]
    best_col, confidence, method, reports, needs_review = inspector._infer_text_column_semantic(raw_rows, headers)
    
    assert best_col == "subject"

def test_greetings_and_footers_rejected():
    # Only low-info fields like greetings, footers, index exist
    raw_rows = [
        {
            "index": "1",
            "greeting": "hi",
            "footer": "unsubscribe",
            "label": "spam"
        }
    ] * 10
    
    inspector = DatasetInspector(reports_dir=".")
    headers = ["index", "greeting", "footer", "label"]
    best_col, confidence, method, reports, needs_review = inspector._infer_text_column_semantic(raw_rows, headers)
    
    # Since all are low-info, needs_review must be true
    assert needs_review == True

def test_manifest_generation_stores_confidence():
    with tempfile.TemporaryDirectory() as tmpdir:
        csv_path = os.path.join(tmpdir, "dataset.csv")
        with open(csv_path, "w", encoding="utf-8") as f:
            f.write("body,label\n")
            f.write('"Hello, click here to verify your bank account login credentials and OTP password. Regards, Support","spam"\n')
            f.write('"Hi there, just wanted to check in and say hello. See you soon.","safe"\n')
            
        generator = DatasetManifestGenerator(reports_dir=tmpdir)
        manifest = generator.generate_or_repair_manifest(csv_path, "test_dataset")
        
        manifest_yaml_path = os.path.join(tmpdir, "manifest.yaml")
        assert os.path.exists(manifest_yaml_path)
        
        with open(manifest_yaml_path, "r", encoding="utf-8") as f:
            yaml_data = yaml.safe_load(f)
            
        assert isinstance(yaml_data["text_column"], dict)
        assert yaml_data["text_column"]["name"] == "body"
        assert yaml_data["text_column"]["confidence"] > 0.0
        assert yaml_data["text_column"]["method"] == "semantic_scoring"
        
        # Test loading the manifest resolves text_column back to string
        loaded = load_manifest(tmpdir)
        assert loaded.text_column == "body"

def test_regression_previous_dataset_types():
    # Ensure SMS dataset works properly
    raw_rows = [
        {
            "v2": "Urgent! Click here to win a free cash prize now. Call 080000.",
            "v1": "spam"
        }
    ] * 10
    inspector = DatasetInspector(reports_dir=".")
    headers = ["v2", "v1"]
    best_col, confidence, method, reports, needs_review = inspector._infer_text_column_semantic(raw_rows, headers)
    assert best_col == "v2"

def test_ingestion_debug_report_and_enhanced_leakage():
    import shutil
    from app.services.ai.ml.training.runner import TrainingRunner
    
    with tempfile.TemporaryDirectory() as tmpdir:
        # Set up folder layout inside tmpdir
        raw_dir = os.path.join(tmpdir, "raw", "email_phishing")
        os.makedirs(raw_dir, exist_ok=True)
        os.makedirs(os.path.join(tmpdir, "reports"), exist_ok=True)
        os.makedirs(os.path.join(tmpdir, "processed"), exist_ok=True)
        os.makedirs(os.path.join(tmpdir, "versions"), exist_ok=True)
        
        # Write CSV dataset with duplicate text but conflicting labels to trigger leakage conflict report
        csv_path = os.path.join(raw_dir, "phishing_email.csv")
        with open(csv_path, "w", encoding="utf-8") as f:
            f.write("body,label\n")
            f.write('"Hi click here to login to bank account OTP credentials","spam"\n')
            # Same canonical text, conflicting label
            f.write('"Hi click here to login to bank account OTP credentials","safe"\n')
            
        runner = TrainingRunner(base_dir=tmpdir)
        
        # Discover and prepare
        active_datasets = runner.discovery.discover_datasets()
        assert len(active_datasets) == 1
        
        # Let's run generating raw records and cleaning
        file_path, folder_name, manifest = active_datasets[0]
        from app.services.ai.ml.dataset.factory import DatasetLoaderFactory
        loader = DatasetLoaderFactory.get_loader(file_path)
        raw_records = loader.load(file_path, manifest.text_column, manifest.label_column)
        
        # Check that loader tracks original row numbers and dictionaries
        assert raw_records[0]["original_row_number"] == 2  # first data row
        assert raw_records[0]["complete_original_row"]["body"] == "Hi click here to login to bank account OTP credentials"
        
        cleaned = runner.cleaner.clean_records(raw_records, manifest.name, os.path.join(tmpdir, "processed"))
        for idx, r in enumerate(cleaned):
            r["channel"] = folder_name.split("_")[0]
            r["dataset_source"] = manifest.name
            r["original_dataset_file"] = os.path.basename(file_path)
            r["original_dataset_folder"] = folder_name
            r["selected_text_column"] = manifest.text_column
            r["record_id"] = f"{manifest.name}_{idx}"
            
        # Run debug report generator
        runner._generate_ingestion_debug_report(active_datasets)
        
        # Verify debug report file exists and has correct info
        debug_report_path = os.path.join(tmpdir, "reports", "ingestion_debug_report.json")
        assert os.path.exists(debug_report_path)
        with open(debug_report_path, "r", encoding="utf-8") as f:
            debug_data = json.load(f)
            
        assert len(debug_data) == 1
        entry = debug_data[0]
        assert entry["original_dataset_filename"] == "phishing_email.csv"
        assert entry["inferred_text_column"] == "body"
        assert len(entry["first_5_values_selected_text_column"]) == 2
        assert entry["average_text_length"] > 0.0
        
        # Verify enhanced leakage detailed report contains correct fields on conflict
        with pytest.raises(ValueError) as exc:
            runner.leakage_detector.prevent_leakage_and_deduplicate(cleaned, os.path.join(tmpdir, "reports"))
            
        leakage_report_path = os.path.join(tmpdir, "reports", "detailed_leakage_report.json")
        assert os.path.exists(leakage_report_path)
        with open(leakage_report_path, "r", encoding="utf-8") as f:
            leakage_data = json.load(f)
            
        assert len(leakage_data["unresolved_duplicates"]) == 1
        conflict = leakage_data["unresolved_duplicates"][0]
        assert "canonical_hash" in conflict
        assert conflict["full_selected_text"] == "hi click here to login to bank account otp credentials"
        
        rec_details = conflict["records"][0]
        assert rec_details["original_dataset_file"] == "phishing_email.csv"
        assert rec_details["original_dataset_folder"] == "email_phishing"
        assert rec_details["selected_text_column"] == "body"
        assert rec_details["original_row_number"] in [2, 3]
        assert "complete_original_row" in rec_details
        assert rec_details["complete_original_row"]["body"] == "Hi click here to login to bank account OTP credentials"
