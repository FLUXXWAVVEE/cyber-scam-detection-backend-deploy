from app.services.ai.features.extractor import FeatureExtractor

def test_feature_extractor():
    extractor = FeatureExtractor()
    text = "urgent updates: please verify credentials at http://verify-bank.com"
    tokens = ["urgent", "updates", "please", "verify", "credentials"]
    urls = ["http://verify-bank.com"]
    
    features = extractor.extract_features(
        text=text,
        tokens=tokens,
        urls=urls,
        channel="sms",
        sender="sender-123"
    )
    
    assert features["char_count"] > 0
    assert features["token_count"] == 5
    assert features["url_count"] == 1
    assert features["has_links"] is True
    assert features["channel_type"] == "sms"
    assert features["is_urgent_with_link"] is True
    assert features["caps_ratio"] == 0.0
