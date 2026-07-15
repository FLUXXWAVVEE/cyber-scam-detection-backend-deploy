import io
import pytest
from fastapi.testclient import TestClient
from app.schemas.common import ComponentStatusState

def test_scan_text_success(client: TestClient, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "ML_ENABLED", True)
    
    payload = {
        "content": "Alert: Your bank account is locked immediately. Transfer funds to verify identity.",
        "sender": "bank-alert",
        "subject": "Account alert"
    }
    response = client.post("/api/v1/scan/text", json=payload)
    assert response.status_code == 201
    res = response.json()
    assert res["prediction_domain"] in ("TEXT_SCAM", "BANKING_SCAM")
    assert "reasons" in res
    assert len(res["reasons"]) > 0
    assert "risk_contributors" in res
    assert "weights_used" in res

def test_scan_url_success(client: TestClient, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "ML_ENABLED", True)
    monkeypatch.setattr(settings, "THREAT_INTELLIGENCE_ENABLED", True)
    monkeypatch.setattr(settings, "VIRUSTOTAL_API_KEY", "dummy-key")
    
    payload = {
        "url": "http://verify-bank-scam.com/login"
    }
    response = client.post("/api/v1/scan/url", json=payload)
    assert response.status_code == 201
    res = response.json()
    assert res["prediction_domain"] == "URL_PHISHING"
    assert res["threat_score"] > 0
    assert "threat" in res["risk_contributors"]

def test_scan_image_with_ocr(client: TestClient, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "OCR_ENABLED", True)
    monkeypatch.setattr(settings, "NLP_ENABLED", True)
    monkeypatch.setattr(settings, "ML_ENABLED", True)
    
    file_content = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"x" * 100
    files = {"file": ("screenshot.png", file_content, "image/png")}
    
    response = client.post("/api/v1/scan/image", files=files)
    assert response.status_code == 201
    res = response.json()
    # Mock OCR Adapter returns suspicious text which is processed
    assert res["component_statuses"]["ocr"] == ComponentStatusState.COMPLETED
    assert res["extracted_text"] is not None

def test_scan_image_with_qr_url(client: TestClient, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "OCR_ENABLED", True)
    monkeypatch.setattr(settings, "NLP_ENABLED", True)
    monkeypatch.setattr(settings, "ML_ENABLED", True)
    monkeypatch.setattr(settings, "THREAT_INTELLIGENCE_ENABLED", True)
    
    file_content = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"x" * 100
    files = {"file": ("qr_test_url.png", file_content, "image/png")}
    
    response = client.post("/api/v1/scan/image", files=files)
    assert response.status_code == 201
    res = response.json()
    assert res["qr_payload"] == "http://scam-verify-bank.com/login"
    assert res["prediction_domain"] == "URL_PHISHING"

def test_scan_email_eml(client: TestClient, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "ML_ENABLED", True)
    monkeypatch.setattr(settings, "NLP_ENABLED", True)
    
    eml_content = (
        "From: admin@scam-pay.in\n"
        "To: victim@example.com\n"
        "Subject: Critical Account locked update\n"
        "Date: Mon, 13 Jul 2026 12:00:00 +0000\n"
        "Content-Type: text/plain; charset=utf-8\n\n"
        "Please transfer funds immediately to verify account."
    ).encode("utf-8")
    
    files = {"file": ("test_message.eml", eml_content, "message/rfc822")}
    response = client.post("/api/v1/scan/email", files=files)
    assert response.status_code == 201
    res = response.json()
    assert res["prediction_domain"] in ("TEXT_SCAM", "BANKING_SCAM")
    assert "transfer" in res["extracted_text"].lower()

def test_scan_file_text_fallback(client: TestClient):
    file_content = "This is a simple text file with transfer keywords inside it.".encode("utf-8")
    files = {"file": ("plain_text.txt", file_content, "text/plain")}
    response = client.post("/api/v1/scan/file", files=files)
    assert response.status_code == 201
    res = response.json()
    assert "transfer" in res["extracted_text"].lower()

def test_ml_feature_inconsistency_fallback(client: TestClient, monkeypatch):
    # Enable ML but don't provide active trained models to cause fallback to Rule Engine
    from app.core.config import settings
    from app.services.ai.ml.registry import ModelRegistry
    monkeypatch.setattr(settings, "ML_ENABLED", True)
    monkeypatch.setattr(ModelRegistry, "get_metadata", lambda *args, **kwargs: None)
    monkeypatch.setattr(ModelRegistry, "get_active_model", lambda *args, **kwargs: None)
    monkeypatch.setattr(ModelRegistry, "_active_model", property(lambda self: None), raising=False)
    monkeypatch.setattr(ModelRegistry, "_active_metadata", property(lambda self: None), raising=False)
    
    payload = {"content": "Normal text update for login page."}
    response = client.post("/api/v1/scan/text", json=payload)
    assert response.status_code == 201
    res = response.json()
    # Should fall back to indicators/rules safely
    assert res["component_statuses"]["ml"] in (ComponentStatusState.UNAVAILABLE, ComponentStatusState.FAILED)
    assert res["risk_score"] is not None

def test_manual_validation_scam_text_scenarios(client: TestClient, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "ML_ENABLED", True)
    
    # 1. Lottery winnings
    response = client.post("/api/v1/scan/text", json={
        "content": "Congratulations! You have won ₹25,00,000. Click http://claim-prize-now.com immediately to receive your reward."
    })
    assert response.status_code == 201
    res = response.json()
    assert res["prediction"] == "scam"
    assert res["risk_level"] in ("medium", "high")
    assert any("Financial Bait" in r or "Urgency" in r for r in res["reasons"])
    
    # 2. Fake KYC Update
    response = client.post("/api/v1/scan/text", json={
        "content": "Dear customer, your bank KYC has expired. Update immediately at http://fake-kyc-verify.com to avoid account suspension."
    })
    assert response.status_code == 201
    res = response.json()
    assert res["prediction"] == "scam"
    assert any("Credential & OTP Harvesting" in r or "Urgency" in r for r in res["reasons"])
    
    # 3. Fake SBI suspension
    response = client.post("/api/v1/scan/text", json={
        "content": "Your SBI account has been suspended. Verify immediately at http://fake-sbi-login.com or your account will be permanently blocked."
    })
    assert response.status_code == 201
    res = response.json()
    assert res["prediction"] == "scam"
    assert any("Urgency" in r for r in res["reasons"])

    # 4. UPI payment request
    response = client.post("/api/v1/scan/text", json={
        "content": "You have received a payment request of ₹10,000. Click the UPI link http://fake-upi-pay.in to scan qr deposit money."
    })
    assert response.status_code == 201
    res = response.json()
    assert res["prediction"] == "scam"
    assert any("Suspicious UPI/Payment" in r for r in res["reasons"])

    # 5. WhatsApp impersonation
    response = client.post("/api/v1/scan/text", json={
        "content": "Hey mom, I lost my phone. This is my new number. Can you transfer ₹5000 urgently?"
    })
    assert response.status_code == 201
    res = response.json()
    assert res["prediction"] == "scam"

def test_manual_validation_legitimate_text_scenarios(client: TestClient, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "ML_ENABLED", True)
    
    # 1. Bank transaction alert
    response = client.post("/api/v1/scan/text", json={
        "content": "Your account XXX123 has been credited with ₹5,000. Available balance is ₹25,000."
    })
    assert response.status_code == 201
    res = response.json()
    # It has transaction keywords but no urgency/coercion or phishing URLs, so should be safe
    assert res["prediction"] == "safe"
    
    # 2. OTP notifications
    response = client.post("/api/v1/scan/text", json={
        "content": "Your OTP for transaction verification is 482910. Do not share this with anyone."
    })
    assert response.status_code == 201
    res = response.json()
    assert res["prediction"] == "safe"

    # 3. Order confirmations
    response = client.post("/api/v1/scan/text", json={
        "content": "Your order #98273 has been confirmed. Track shipping status at https://official-delivery.com/track."
    })
    assert response.status_code == 201
    res = response.json()
    assert res["prediction"] == "safe"

    # 4. Benign personal conversation
    response = client.post("/api/v1/scan/text", json={
        "content": "Hey, are we still meeting for lunch today at 1 PM?"
    })
    assert response.status_code == 201
    res = response.json()
    assert res["prediction"] == "safe"

def test_manual_validation_url_scenarios(client: TestClient, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "ML_ENABLED", True)
    monkeypatch.setattr(settings, "THREAT_INTELLIGENCE_ENABLED", True)
    
    # 1. Known phishing URL (triggers PhishTank mock keyword "bank")
    response = client.post("/api/v1/scan/url", json={
        "url": "http://verify-bank-login-security.com"
    })
    assert response.status_code == 201
    res = response.json()
    assert res["prediction"] == "scam"
    assert res["threat_score"] >= 80
    assert any("PhishTank" in r for r in res["reasons"])
    
    # 2. Legitimate bank domain
    response = client.post("/api/v1/scan/url", json={
        "url": "https://www.sbi.co.in"
    })
    assert response.status_code == 201
    res = response.json()
    # It has the word "sbi" or "co", which doesn't trigger phishing signatures in simulated providers
    assert res["prediction"] == "safe"
    assert res["threat_score"] < 40

    # 3. Benign website
    response = client.post("/api/v1/scan/url", json={
        "url": "https://www.wikipedia.org"
    })
    assert response.status_code == 201
    res = response.json()
    assert res["prediction"] == "safe"

def test_manual_validation_email_scenarios(client: TestClient, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "ML_ENABLED", True)
    monkeypatch.setattr(settings, "NLP_ENABLED", True)

    # 1. Credential harvesting / BEC email
    eml_content = (
        "From: ceo@company-urgent.com\n"
        "To: employee@example.com\n"
        "Subject: Urgent Action: Wire Transfer Supplier Payment\n\n"
        "Please transfer funds immediately for invoice 829. Verify account CVV password OTP."
    ).encode("utf-8")
    
    files = {"file": ("bec.eml", eml_content, "message/rfc822")}
    response = client.post("/api/v1/scan/email", files=files)
    assert response.status_code == 201
    res = response.json()
    assert res["prediction"] == "scam"
    assert res["risk_level"] in ("medium", "high")

    # 2. Legitimate newsletter email
    legit_eml = (
        "From: updates@technology-news.com\n"
        "To: subscriber@example.com\n"
        "Subject: Weekly Remote Work Best Practices\n\n"
        "Hello readers, here is our weekly update on productivity, tools, and developer setup."
    ).encode("utf-8")
    
    files = {"file": ("news.eml", legit_eml, "message/rfc822")}
    response = client.post("/api/v1/scan/email", files=files)
    assert response.status_code == 201
    res = response.json()
    assert res["prediction"] == "safe"

