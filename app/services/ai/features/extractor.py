from typing import Dict, Any, List, Optional
from app.services.ai.features.lexical import extract_lexical_features
from app.services.ai.features.statistical import extract_statistical_features
from app.services.ai.features.metadata import extract_metadata_features
from app.services.ai.features.threat import extract_threat_features
from app.services.ai.features.semantic import extract_semantic_features
from app.services.ai.features.behavioral import extract_behavioral_features

class FeatureExtractor:
    """Aggregates multi-category features into a structured dictionary ready for ML classification."""
    
    def extract_features(
        self,
        text: str,
        tokens: List[str],
        urls: List[str],
        channel: str,
        sender: Optional[str] = None,
        subject: Optional[str] = None
    ) -> Dict[str, Any]:
        """Runs lexical, statistical, metadata, threat, semantic, and behavioral sub-extractors.
        
        Returns:
            Dict containing unified, structured feature values.
        """
        features = {}
        
        # 1. Lexical
        features.update(extract_lexical_features(text, tokens))
        
        # 2. Statistical
        features.update(extract_statistical_features(text))
        
        # 3. Metadata
        features.update(extract_metadata_features(channel, sender, subject))
        
        # 4. Threat
        features.update(extract_threat_features(urls))
        
        # 5. Semantic
        features.update(extract_semantic_features(tokens))
        
        # 6. Behavioral
        features.update(extract_behavioral_features(tokens, len(urls)))
        
        return features
