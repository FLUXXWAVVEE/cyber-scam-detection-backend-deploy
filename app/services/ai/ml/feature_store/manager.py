import logging
from typing import List, Dict, Any, Optional
from app.services.ai.ml.feature_store.cache import FeatureCache
from app.services.ai.ml.feature_store.metadata import FeatureStoreMetadata
from app.services.ai.features.extractor import FeatureExtractor
from app.services.ai.nlp.preprocessor import NLPPreprocessor
from app.services.ai.url_analysis.extractor import extract_urls

logger = logging.getLogger("app.services.ai.ml.feature_store.manager")

class FeatureStoreManager:
    """Orchestrates features caching and extraction pipelines for training iterations."""
    
    def __init__(self, cache_dir: str = "datasets/processed/features_store"):
        self.cache = FeatureCache(cache_dir)
        self.meta = FeatureStoreMetadata(cache_dir)
        self.extractor = FeatureExtractor()
        self.nlp = NLPPreprocessor()
        
    def get_or_create_features(
        self,
        records: List[Dict[str, Any]],
        dataset_hash: str,
        channel_fallback: str = "sms"
    ) -> List[Dict[str, Any]]:
        """Retrieves cached feature records if hit, otherwise processes records and populates cache."""
        cached_data = self.cache.load_cached_features(dataset_hash)
        if cached_data is not None:
            return cached_data.get("features", [])
            
        logger.info(f"Feature Cache Miss for hash {dataset_hash}. Processing feature extractions...")
        
        features_list = []
        for r in records:
            text = r.get("text", "")
            label = r.get("label", "safe")
            channel = r.get("channel", channel_fallback)
            
            # Parse tokens and URLs
            nlp_res = self.nlp.preprocess_text(text)
            tokens = nlp_res.get("tokens", [])
            urls = extract_urls(text)
            
            # Run extractor
            feats = self.extractor.extract_features(
                text=text,
                tokens=tokens,
                urls=urls,
                channel=channel
            )
            # Include ground-truth label for split training context
            feats["label"] = label
            features_list.append(feats)
            
        # Cache features and metadata
        self.cache.save_cached_features(dataset_hash, {"features": features_list})
        
        feature_keys = list(features_list[0].keys()) if features_list else []
        self.meta.save_metadata(dataset_hash, feature_keys)
        
        return features_list
