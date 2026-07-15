import os
import json
import logging
from typing import Dict, Any, Optional

logger = logging.getLogger("app.services.ai.ml.feature_store.cache")

class FeatureCache:
    """Manages raw cache writes and reads for feature stores."""
    
    def __init__(self, cache_dir: str = "datasets/processed/features_store"):
        self.cache_dir = cache_dir
        os.makedirs(cache_dir, exist_ok=True)
        
    def get_cache_path(self, dataset_hash: str) -> str:
        return os.path.join(self.cache_dir, f"features_{dataset_hash}.json")
        
    def load_cached_features(self, dataset_hash: str) -> Optional[Dict[str, Any]]:
        """Loads cached features list from file if it exists."""
        path = self.get_cache_path(dataset_hash)
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    logger.info(f"Feature Cache Hit: Loaded cached features from {path}")
                    return json.load(f)
            except Exception as e:
                logger.warning(f"Failed to read feature cache file {path}: {str(e)}")
        return None
        
    def save_cached_features(self, dataset_hash: str, features: Dict[str, Any]):
        """Serializes features map to disk."""
        path = self.get_cache_path(dataset_hash)
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(features, f, indent=2)
            logger.info(f"Feature Cache Saved: Cached feature records to {path}")
        except Exception as e:
            logger.error(f"Failed to write feature cache file {path}: {str(e)}")
            
    def clear_cache(self, dataset_hash: str) -> bool:
        path = self.get_cache_path(dataset_hash)
        if os.path.exists(path):
            os.remove(path)
            return True
        return False
