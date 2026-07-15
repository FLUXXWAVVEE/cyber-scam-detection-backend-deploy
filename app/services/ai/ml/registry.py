import os
import json
import pickle
import logging
from datetime import datetime, timezone
from typing import Dict, Any, Optional, Tuple, List
from app.services.interfaces.ml import MLDetectionServiceInterface
from app.core.config import settings

logger = logging.getLogger("app.services.ai.ml.registry")

VALID_LIFECYCLE_STATES = {
    "untrained", "training", "trained", "validated", "production", "deprecated"
}

# Define valid next transitions from each state
VALID_TRANSITIONS = {
    "untrained": {"training"},
    "training": {"trained", "untrained"},
    "trained": {"validated", "deprecated"},
    "validated": {"production", "deprecated"},
    "production": {"deprecated"},
    "deprecated": set()
}

class ModelMetadata:
    """Stores detailed tracking attributes of a registered machine learning model."""
    def __init__(
        self,
        version: str,
        framework: str,
        trained_at: str,
        dataset_version: str,
        metrics: Dict[str, float],
        file_hash: str,
        threshold: float = 0.5,
        status: str = "active",
        lifecycle_state: str = "trained",
        experiment_id: Optional[str] = None,
        feature_keys: Optional[List[str]] = None
    ):
        self.version = version
        self.framework = framework
        self.trained_at = trained_at
        self.dataset_version = dataset_version
        self.metrics = metrics
        self.file_hash = file_hash
        self.threshold = threshold
        self.status = status
        self.lifecycle_state = lifecycle_state
        self.experiment_id = experiment_id
        self.feature_keys = feature_keys if feature_keys is not None else []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "framework": self.framework,
            "trained_at": self.trained_at,
            "dataset_version": self.dataset_version,
            "metrics": self.metrics,
            "file_hash": self.file_hash,
            "threshold": self.threshold,
            "status": self.status,
            "lifecycle_state": self.lifecycle_state,
            "experiment_id": self.experiment_id,
            "feature_keys": self.feature_keys
        }

class DomainRouterRule:
    """Base interface for dynamic prediction domain routing rules."""
    def match(self, features: Dict[str, Any]) -> Optional[str]:
        raise NotImplementedError()

class QRScamRule(DomainRouterRule):
    def match(self, features: Dict[str, Any]) -> Optional[str]:
        if features.get("channel") == "qr" or "qr" in str(features.get("text", "")).lower():
            return "QR_SCAM"
        return None

class WhatsAppScamRule(DomainRouterRule):
    def match(self, features: Dict[str, Any]) -> Optional[str]:
        if features.get("channel") == "whatsapp" or "whatsapp" in str(features.get("text", "")).lower():
            return "TEXT_SCAM"
        return None

class FinancialFraudRule(DomainRouterRule):
    def match(self, features: Dict[str, Any]) -> Optional[str]:
        if features.get("channel") == "transaction" or "amount" in features or "transaction_type" in features:
            return "FINANCIAL_FRAUD"
        return None

class BankingScamRule(DomainRouterRule):
    def match(self, features: Dict[str, Any]) -> Optional[str]:
        text_lower = str(features.get("text", "")).lower()
        subject_lower = str(features.get("subject", "")).lower()
        bank_keywords = {"bank", "card", "account", "credit", "debit", "transaction", "otp", "routing", "swift"}
        if any(kw in text_lower or kw in subject_lower for kw in bank_keywords):
            return "TEXT_SCAM"
        return None

class URLPhishingRule(DomainRouterRule):
    def match(self, features: Dict[str, Any]) -> Optional[str]:
        channel = features.get("channel")
        text = str(features.get("text", "")).strip()
        if channel in ("web", "url"):
            return "URL_PHISHING"
        if text.startswith(("http://", "https://", "www.")) and " " not in text:
            return "URL_PHISHING"
        return None

class DefaultTextScamRule(DomainRouterRule):
    def match(self, features: Dict[str, Any]) -> Optional[str]:
        return "TEXT_SCAM"

class ModelRegistry(MLDetectionServiceInterface):
    """Registry coordinating model retrieval, version tracking, and inference delegation."""
    
    def __init__(self, registry_file: str = "models/registry.json"):
        self.registry_file = registry_file
        self._active_model: Optional[Any] = None
        self._active_metadata: Optional[ModelMetadata] = None
        
        self._active_models: Dict[str, Any] = {}
        self._active_metadatas: Dict[str, ModelMetadata] = {}
        
        self.routing_rules: List[DomainRouterRule] = [
            URLPhishingRule(),
            FinancialFraudRule(),
            QRScamRule(),
            WhatsAppScamRule(),
            BankingScamRule(),
            DefaultTextScamRule()
        ]
        self._load_registry_data()
        
    def register_routing_rule(self, rule: DomainRouterRule):
        """Allows dynamic external routing extensions without modifying class definition."""
        self.routing_rules.insert(0, rule)
        
    def _load_registry_data(self) -> List[Dict[str, Any]]:
        """Loads registered models from models/registry.json file."""
        if os.path.exists(self.registry_file):
            try:
                with open(self.registry_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        for item in data:
                            if item.get("lifecycle_state") == "production":
                                domain = item.get("domain", "TEXT_SCAM")
                                meta = ModelMetadata(**{k: v for k, v in item.items() if k != "domain"})
                                self._active_metadatas[domain] = meta
                                self._load_production_model_binary_for_domain(domain, meta)
                        return data
            except Exception as e:
                logger.error(f"Failed to read model registry file {self.registry_file}: {str(e)}")
        return []

    def _load_production_model_binary_for_domain(self, domain: str, metadata: ModelMetadata):
        """Loads the serialized production model file from disk into memory."""
        exp_id = metadata.experiment_id
        version = metadata.version
        
        model_dir = os.path.dirname(self.registry_file)
        model_path_domain = os.path.join(model_dir, "experiments", domain, exp_id, f"model_{version}.pkl")
        model_path_legacy = os.path.join(model_dir, "experiments", exp_id, f"model_{version}.pkl")
        
        model_path = model_path_domain if os.path.exists(model_path_domain) else model_path_legacy
        
        if os.path.exists(model_path):
            try:
                with open(model_path, "rb") as f:
                    model = pickle.load(f)
                self._active_models[domain] = model
                if domain == "TEXT_SCAM":
                    self._active_model = model
                    self._active_metadata = metadata
                logger.info(f"Loaded active production ML model for domain '{domain}' version {version} from {model_path}")
            except Exception as e:
                logger.error(f"Failed to deserialize production model binary for domain '{domain}' from {model_path}: {str(e)}")
        else:
            logger.warning(f"Production model binary not found at path {model_path_domain} or legacy {model_path_legacy}")

    def _save_registry_data(self, registry_records: List[Dict[str, Any]]):
        os.makedirs(os.path.dirname(self.registry_file), exist_ok=True)
        try:
            with open(self.registry_file, "w", encoding="utf-8") as f:
                json.dump(registry_records, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save registry file: {str(e)}")

    def validate_registry_before_training(
        self,
        new_model_version: str,
        new_dataset_version: str,
        new_experiment_id: str,
        framework: str,
        domain: str = "TEXT_SCAM"
    ):
        """Validates registry consistency guidelines before beginning training run."""
        records = self._load_registry_data()
        
        for item in records:
            if item.get("domain", "TEXT_SCAM") == domain:
                if item.get("version") == new_model_version:
                    raise ValueError(
                        f"Registry Pre-Validation Error: Model version '{new_model_version}' already exists for domain '{domain}'."
                    )
                if item.get("experiment_id") == new_experiment_id:
                    raise ValueError(
                        f"Registry Pre-Validation Error: Experiment ID '{new_experiment_id}' already exists for domain '{domain}'."
                    )
                
        logger.info(
            f"Pre-validation passed for domain '{domain}': Model version {new_model_version} is unique. "
            f"Dataset version {new_dataset_version} is valid."
        )

    def register_new_model_run(
        self,
        version: str,
        framework: str,
        dataset_version: str,
        metrics: Dict[str, float],
        file_hash: str,
        experiment_id: str,
        feature_keys: List[str],
        threshold: float = 0.5,
        lifecycle_state: str = "trained",
        domain: str = "TEXT_SCAM"
    ):
        """Appends new trained model metadata to registry.json and reloads active settings."""
        records = self._load_registry_data()
        
        new_meta = ModelMetadata(
            version=version,
            framework=framework,
            trained_at=datetime.now(timezone.utc).isoformat(),
            dataset_version=dataset_version,
            metrics=metrics,
            file_hash=file_hash,
            threshold=threshold,
            status="active",
            lifecycle_state=lifecycle_state,
            experiment_id=experiment_id,
            feature_keys=feature_keys
        )
        
        if lifecycle_state == "production":
            for item in records:
                if item.get("domain", "TEXT_SCAM") == domain and item.get("lifecycle_state") == "production":
                    item["lifecycle_state"] = "deprecated"
            self._active_metadatas[domain] = new_meta
            self._load_production_model_binary_for_domain(domain, new_meta)
            
        record_dict = new_meta.to_dict()
        record_dict["domain"] = domain
        records.append(record_dict)
        self._save_registry_data(records)
        logger.info(f"Model version {version} registered successfully for domain '{domain}' under experiment run {experiment_id}.")

    def register_model(self, model: Any, metadata: ModelMetadata, domain: str = "TEXT_SCAM"):
        """Registers a loaded model and its corresponding metadata tracker in memory."""
        self._active_models[domain] = model
        self._active_metadatas[domain] = metadata
        if domain == "TEXT_SCAM":
            self._active_model = model
            self._active_metadata = metadata
        logger.info(f"Successfully registered model version {metadata.version} ({metadata.framework}) for domain '{domain}'")
        
    def is_model_available(self, domain: str = "TEXT_SCAM") -> bool:
        """Returns True if a model has been loaded and registered successfully."""
        return (self._active_models.get(domain) is not None or self._active_model is not None) and settings.ML_ENABLED
 
    def get_metadata(self, domain: str = "TEXT_SCAM") -> Optional[ModelMetadata]:
        """Returns the metadata of the currently active model."""
        return self._active_metadatas.get(domain) or self._active_metadata

    def get_active_model(self, domain: str) -> Optional[Any]:
        """Returns the loaded active production model binary for the domain."""
        return self._active_models.get(domain) or (self._active_model if domain == "TEXT_SCAM" else None)

    def route_features(self, features: Dict[str, Any]) -> str:
        """Determines the target prediction domain based on input attributes."""
        if "channel" not in features and "channel_type" in features:
            features = {**features, "channel": features["channel_type"]}
        for rule in self.routing_rules:
            matched = rule.match(features)
            if matched:
                return matched
        return "TEXT_SCAM"

    def predict_scam(self, nlp_features: Any) -> Tuple[Optional[str], Optional[int]]:
        """Automatically routes incoming inputs to the correct prediction domain model."""
        target_domain = self.route_features(nlp_features)
        logger.info(f"Routed ML inference request to domain model: '{target_domain}'")
        
        if not settings.ML_ENABLED:
            logger.debug("ML Inference call skipped: ML disabled.")
            return None, None
            
        model = self._active_models.get(target_domain)
        metadata = self._active_metadatas.get(target_domain)
        
        # Fallback to TEXT_SCAM model if specific domain model not active
        if model is None:
            model = self._active_model
            metadata = self._active_metadata
            
        if model is not None and hasattr(model, "predict") and metadata is not None:
            try:
                feature_keys = metadata.feature_keys
                if not feature_keys:
                    feature_keys = sorted([k for k in nlp_features.keys() if k not in ("label", "text", "channel", "subject")])
                    
                input_row = [float(nlp_features.get(k, 0.0)) for k in feature_keys]
                
                import numpy as np
                X = np.array([input_row])
                
                pred = model.predict(X)[0]
                pred_label = "scam" if pred == 1 else "safe"
                
                if hasattr(model, "predict_proba"):
                    prob = model.predict_proba(X)[0][1]
                    score = int(prob * 100)
                else:
                    score = 100 if pred == 1 else 0
                    
                return pred_label, score
            except Exception as e:
                logger.error(f"Domain '{target_domain}' model inference prediction failed: {str(e)}")
                
        # Fallback mock rule if metadata exists but no model loaded
        fallback_meta = metadata or self._active_metadata
        if fallback_meta is not None:
            score = int(nlp_features.get("scam_keyword_ratio", 0.0) * 100)
            pred = "scam" if score >= int(fallback_meta.threshold * 100) else "safe"
            return pred, score
            
        return None, None
