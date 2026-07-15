import os
import json
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

class FeatureStoreMetadata:
    """Manages metadata specs for cached features."""
    
    def __init__(self, cache_dir: str = "datasets/processed/features_store"):
        self.cache_dir = cache_dir
        os.makedirs(cache_dir, exist_ok=True)
        
    def get_meta_path(self, dataset_hash: str) -> str:
        return os.path.join(self.cache_dir, f"meta_{dataset_hash}.json")
        
    def load_metadata(self, dataset_hash: str) -> Optional[Dict[str, Any]]:
        path = self.get_meta_path(dataset_hash)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        return None
        
    def save_metadata(
        self,
        dataset_hash: str,
        feature_keys: List[str],
        feature_version: str = "1.0.0"
    ):
        path = self.get_meta_path(dataset_hash)
        metadata = {
            "dataset_hash": dataset_hash,
            "feature_version": feature_version,
            "feature_keys": feature_keys,
            "feature_count": len(feature_keys),
            "generated_at": datetime.now(timezone.utc).isoformat()
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)
