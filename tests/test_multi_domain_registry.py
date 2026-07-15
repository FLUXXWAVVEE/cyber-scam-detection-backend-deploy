import os
import json
import pytest
import tempfile
from app.services.ai.ml.registry import ModelRegistry, ModelMetadata, QRScamRule, WhatsAppScamRule
from app.services.ai.ml.dataset.grouping import DatasetGroupManager
from app.services.ai.ml.training.profile import TrainingProfileManager
from app.services.ai.ml.training.runner import TrainingRunner

def test_multi_domain_grouping():
    group_manager = DatasetGroupManager()
    
    # SMS spam, email phishing, whatsapp scams, banking scams -> all mapped to TEXT_SCAM
    # websites -> URL_PHISHING
    # financial fraud -> FINANCIAL_FRAUD
    # qr scams -> QR_SCAM
    # custom unknown type -> CUSTOM_DOMAIN (dynamic data-driven discovery)
    
    from app.services.ai.ml.dataset.manifest import DatasetManifest
    
    manifests = [
        ("path1", "sms_spam", DatasetManifest(name="sms", description="", source="", version="1.0.0", enabled=True, dataset_type="SMS_SPAM", text_column="text", label_column="label")),
        ("path2", "email_phishing", DatasetManifest(name="email", description="", source="", version="1.0.0", enabled=True, dataset_type="EMAIL_PHISHING", text_column="text", label_column="label")),
        ("path3", "phishing_websites", DatasetManifest(name="web", description="", source="", version="1.0.0", enabled=True, dataset_type="PHISHING_WEBSITES", text_column="text", label_column="label")),
        ("path4", "financial_fraud", DatasetManifest(name="fraud", description="", source="", version="1.0.0", enabled=True, dataset_type="FINANCIAL_FRAUD", text_column="text", label_column="label")),
        ("path5", "qr_scams", DatasetManifest(name="qr", description="", source="", version="1.0.0", enabled=True, dataset_type="QR_SCAM", text_column="text", label_column="label")),
        ("path6", "custom_domain", DatasetManifest(name="custom", description="", source="", version="1.0.0", enabled=True, dataset_type="CUSTOM_DOMAIN", text_column="text", label_column="label"))
    ]
    
    groups = group_manager.group_datasets(manifests)
    
    assert len(groups["TEXT_SCAM"]) == 2
    assert len(groups["URL_PHISHING"]) == 1
    assert len(groups["FINANCIAL_FRAUD"]) == 1
    assert len(groups["QR_SCAM"]) == 1
    assert len(groups["CUSTOM_DOMAIN"]) == 1

def test_extensible_routing_and_domain_registry(tmp_path):
    registry_file = os.path.join(tmp_path, "registry.json")
    
    # Create active/production entries in registry.json for multiple domains
    records = [
        {
            "version": "1.0.0",
            "framework": "sklearn",
            "trained_at": "2026-07-13",
            "dataset_version": "v1",
            "metrics": {"f1": 0.9},
            "file_hash": "hash1",
            "threshold": 0.5,
            "status": "active",
            "lifecycle_state": "production",
            "experiment_id": "run_001",
            "feature_keys": ["char_count"],
            "domain": "TEXT_SCAM"
        },
        {
            "version": "1.0.0",
            "framework": "sklearn",
            "trained_at": "2026-07-13",
            "dataset_version": "v1",
            "metrics": {"roc_auc": 0.95},
            "file_hash": "hash2",
            "threshold": 0.5,
            "status": "active",
            "lifecycle_state": "production",
            "experiment_id": "run_001",
            "feature_keys": ["url_count"],
            "domain": "URL_PHISHING"
        }
    ]
    
    with open(registry_file, "w", encoding="utf-8") as f:
        json.dump(records, f)
        
    registry = ModelRegistry(registry_file)
    
    # 1. Extensible routing logic validation
    assert registry.route_features({"text": "Hello click here", "url_count": 0}) == "TEXT_SCAM"
    assert registry.route_features({"text": "Click http://verify.com", "url_count": 1}) == "TEXT_SCAM"
    assert registry.route_features({"channel": "url", "text": "http://verify.com"}) == "URL_PHISHING"
    assert registry.route_features({"channel": "qr", "text": "QR payload details"}) == "QR_SCAM"
    
    # Expose custom router rule addition
    class CustomDomainRule:
        def match(self, features):
            if "custom_feature" in features:
                return "CUSTOM_DOMAIN"
            return None
            
    registry.register_routing_rule(CustomDomainRule())
    assert registry.route_features({"custom_feature": 1.23}) == "CUSTOM_DOMAIN"

def test_automatic_profile_loading(tmp_path):
    mgr = TrainingProfileManager(str(tmp_path))
    mgr.ensure_default_profiles_exist()
    
    # Default created template profiles checks
    assert os.path.exists(os.path.join(tmp_path, "text_scam.json"))
    assert os.path.exists(os.path.join(tmp_path, "url_phishing.json"))
    assert os.path.exists(os.path.join(tmp_path, "financial_fraud.json"))
    assert os.path.exists(os.path.join(tmp_path, "banking_scam.json"))
    assert os.path.exists(os.path.join(tmp_path, "qr_scam.json"))
    assert os.path.exists(os.path.join(tmp_path, "whatsapp_scam.json"))
    
    prof = mgr.load_profile("BANKING_SCAM")
    assert prof["dataset_group"] == "BANKING_SCAM"

def test_end_to_end_multi_domain_training(tmp_path):
    # Setup directories
    raw_text_dir = os.path.join(tmp_path, "raw", "sms_spam")
    raw_url_dir = os.path.join(tmp_path, "raw", "website_phishing")
    os.makedirs(raw_text_dir, exist_ok=True)
    os.makedirs(raw_url_dir, exist_ok=True)
    
    # Write dataset csv and manifest files
    with open(os.path.join(raw_text_dir, "sms.csv"), "w", encoding="utf-8") as f:
        f.write("text,label\nUrgent claim prize alert,spam\nHello how are you doing?,ham\nWinner claim cash prize!,spam\nMeeting scheduled tomorrow,ham\n")
    with open(os.path.join(raw_text_dir, "manifest.yaml"), "w", encoding="utf-8") as f:
        f.write("name: sms_spam\ndataset_type: SMS_SPAM\ntext_column: text\nlabel_column: label\n")
        
    with open(os.path.join(raw_url_dir, "urls.csv"), "w", encoding="utf-8") as f:
        f.write("text,label\nhttp://phish-link.com,spam\nhttp://google.com,ham\nhttp://scam-site.org,spam\nhttp://microsoft.com,ham\n")
    with open(os.path.join(raw_url_dir, "manifest.yaml"), "w", encoding="utf-8") as f:
        f.write("name: website_phishing\ndataset_type: PHISHING_WEBSITES\ntext_column: text\nlabel_column: label\n")
        
    runner = TrainingRunner(base_dir=str(tmp_path), models_dir=os.path.join(tmp_path, "models"))
    
    config = {
        "train_split": 0.5,
        "val_split": 0.25,
        "test_split": 0.25,
        "random_seed": 42,
        "training_strategy": "sklearn",
        "candidate_algorithms": ["logistic_regression", "random_forest"]
    }
    
    # Run multi-domain pipeline training automatically in one run!
    res = runner.run_pipeline(config)
    assert res["status"] == "completed"
    
    # Confirm both TEXT_SCAM and URL_PHISHING domains were trained and stored!
    domains = res["domains"]
    assert "TEXT_SCAM" in domains
    assert "URL_PHISHING" in domains
    
    # Confirm domain-nested experiments folders layout exists
    assert os.path.exists(os.path.join(tmp_path, "models", "experiments", "TEXT_SCAM", "run_001"))
    assert os.path.exists(os.path.join(tmp_path, "models", "experiments", "URL_PHISHING", "run_001"))
    
    # Confirm registry updated correctly with both domains entries
    registry_file = os.path.join(tmp_path, "models", "registry.json")
    assert os.path.exists(registry_file)
    with open(registry_file, "r", encoding="utf-8") as f:
        reg_data = json.load(f)
    assert len(reg_data) == 2
    assert reg_data[0]["domain"] in ("TEXT_SCAM", "URL_PHISHING")
    assert reg_data[1]["domain"] in ("TEXT_SCAM", "URL_PHISHING")
