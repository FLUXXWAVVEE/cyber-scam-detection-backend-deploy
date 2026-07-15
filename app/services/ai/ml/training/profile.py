import os
import json
import logging
from typing import Dict, Any, List

logger = logging.getLogger("app.services.ai.ml.training.profile")

class TrainingProfileManager:
    """Manages ML training profiles for different threat classification groups (TEXT_SCAM, URL_PHISHING, etc.)."""
    
    def __init__(self, profiles_dir: str = "training_profiles"):
        self.profiles_dir = profiles_dir
        
    def ensure_default_profiles_exist(self):
        """Creates standard template profiles if training_profiles folder is missing."""
        os.makedirs(self.profiles_dir, exist_ok=True)
        
        # 1. Text Scam Profile
        text_scam_path = os.path.join(self.profiles_dir, "text_scam.json")
        if not os.path.exists(text_scam_path):
            text_scam_profile = {
                "dataset_group": "TEXT_SCAM",
                "candidate_algorithms": ["logistic_regression", "random_forest", "linear_svm", "naive_bayes", "gradient_boosting"],
                "primary_metric": "f1",
                "hyperparameters": {
                    "random_forest": {"n_estimators": 100, "max_depth": None},
                    "logistic_regression": {"max_iter": 1000, "C": 1.0},
                    "gradient_boosting": {"n_estimators": 100, "learning_rate": 0.1}
                },
                "train_split": 0.70,
                "val_split": 0.15,
                "test_split": 0.15
            }
            self._save_profile(text_scam_path, text_scam_profile)
            
        # 2. URL Phishing Profile
        url_phish_path = os.path.join(self.profiles_dir, "url_phishing.json")
        if not os.path.exists(url_phish_path):
            url_phish_profile = {
                "dataset_group": "URL_PHISHING",
                "candidate_algorithms": ["logistic_regression", "random_forest", "gradient_boosting"],
                "primary_metric": "roc_auc",
                "hyperparameters": {
                    "random_forest": {"n_estimators": 150, "max_depth": 10},
                    "logistic_regression": {"max_iter": 500, "C": 0.5}
                },
                "train_split": 0.70,
                "val_split": 0.15,
                "test_split": 0.15
            }
            self._save_profile(url_phish_path, url_phish_profile)
            
        # 3. Financial Fraud Profile
        fraud_path = os.path.join(self.profiles_dir, "financial_fraud.json")
        if not os.path.exists(fraud_path):
            fraud_profile = {
                "dataset_group": "FINANCIAL_FRAUD",
                "candidate_algorithms": ["random_forest", "gradient_boosting"],
                "primary_metric": "f1",
                "hyperparameters": {
                    "random_forest": {"n_estimators": 100, "max_depth": 12}
                },
                "train_split": 0.80,
                "val_split": 0.10,
                "test_split": 0.10
            }
            self._save_profile(fraud_path, fraud_profile)

        # 4. Banking Scam Profile
        banking_path = os.path.join(self.profiles_dir, "banking_scam.json")
        if not os.path.exists(banking_path):
            banking_profile = {
                "dataset_group": "BANKING_SCAM",
                "candidate_algorithms": ["logistic_regression", "random_forest", "naive_bayes"],
                "primary_metric": "f1",
                "hyperparameters": {
                    "random_forest": {"n_estimators": 100}
                },
                "train_split": 0.70,
                "val_split": 0.15,
                "test_split": 0.15
            }
            self._save_profile(banking_path, banking_profile)

        # 5. QR Scam Profile
        qr_path = os.path.join(self.profiles_dir, "qr_scam.json")
        if not os.path.exists(qr_path):
            qr_profile = {
                "dataset_group": "QR_SCAM",
                "candidate_algorithms": ["logistic_regression", "random_forest"],
                "primary_metric": "accuracy",
                "hyperparameters": {},
                "train_split": 0.70,
                "val_split": 0.15,
                "test_split": 0.15
            }
            self._save_profile(qr_path, qr_profile)

        # 6. WhatsApp Scam Profile
        whatsapp_path = os.path.join(self.profiles_dir, "whatsapp_scam.json")
        if not os.path.exists(whatsapp_path):
            whatsapp_profile = {
                "dataset_group": "WHATSAPP_SCAM",
                "candidate_algorithms": ["logistic_regression", "random_forest", "gradient_boosting"],
                "primary_metric": "f1",
                "hyperparameters": {
                    "random_forest": {"n_estimators": 100}
                },
                "train_split": 0.70,
                "val_split": 0.15,
                "test_split": 0.15
            }
            self._save_profile(whatsapp_path, whatsapp_profile)

    def _save_profile(self, path: str, profile: dict):
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(profile, f, indent=2)
            logger.info(f"Generated default training profile template at {path}")
        except Exception as e:
            logger.error(f"Failed to generate training profile template at {path}: {str(e)}")

    def load_profile(self, group_name: str) -> Dict[str, Any]:
        """Loads the profile file matching the specified prediction group name (e.g. TEXT_SCAM)."""
        self.ensure_default_profiles_exist()
        
        filename = f"{group_name.lower().strip()}.json"
        profile_path = os.path.join(self.profiles_dir, filename)
        
        if os.path.exists(profile_path):
            try:
                with open(profile_path, "r", encoding="utf-8") as f:
                    profile = json.load(f)
                    logger.info(f"Successfully loaded training profile from {profile_path}")
                    return profile
            except Exception as e:
                logger.error(f"Failed to parse profile {profile_path}: {str(e)}")
                
        # Default fallback config if profile file is missing or unreadable
        logger.warning(f"Training profile '{filename}' not found. Using default orchestration parameters.")
        return {
            "dataset_group": group_name,
            "candidate_algorithms": ["logistic_regression", "random_forest"],
            "primary_metric": "f1",
            "hyperparameters": {},
            "train_split": 0.70,
            "val_split": 0.15,
            "test_split": 0.15
        }
