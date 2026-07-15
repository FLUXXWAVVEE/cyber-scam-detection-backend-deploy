from typing import Dict, Any, List

def extract_threat_features(urls: List[str]) -> Dict[str, Any]:
    """Computes features from matched URL lists."""
    url_count = len(urls)
    
    return {
        "url_count": url_count,
        "has_links": url_count > 0,
    }
