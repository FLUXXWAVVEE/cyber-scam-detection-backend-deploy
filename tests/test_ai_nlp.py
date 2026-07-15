from app.services.ai.nlp.cleaner import clean_text, strip_emojis
from app.services.ai.nlp.preprocessor import NLPPreprocessor

def test_clean_text():
    raw = "  Hello   World! 🌟 "
    cleaned = clean_text(raw)
    assert cleaned == "hello world! 🌟"

def test_strip_emojis():
    raw = "hello 🚨 world 💥"
    stripped = strip_emojis(raw)
    assert stripped.strip() == "hello  world"

def test_nlp_preprocessor():
    preprocessor = NLPPreprocessor()
    payload = preprocessor.preprocess_text("Transfer money immediately via http://pay-scam.in")
    assert payload["length"] > 0
    assert "money" in payload["tokens"]
    assert "immediately" in payload["tokens"]
