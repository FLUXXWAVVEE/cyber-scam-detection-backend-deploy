from app.services.ai.rules.rule_engine import ScamRuleIndicatorEngine

def test_rule_engine_matching():
    engine = ScamRuleIndicatorEngine()
    
    # Text matching urgency and credential harvesting
    text = "Action required: update your kyc details and share otp immediately."
    matches, score = engine.detect_indicators(text)
    
    assert len(matches) > 0
    # Capped at 100
    assert 0 < score <= 100
    
    # Types matched
    matched_types = [m.type for m in matches]
    assert "urgency" in matched_types
    assert "credential_harvesting" in matched_types

def test_rule_engine_empty():
    engine = ScamRuleIndicatorEngine()
    matches, score = engine.detect_indicators("")
    assert matches == []
    assert score == 0
