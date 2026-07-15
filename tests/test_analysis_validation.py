from fastapi.testclient import TestClient

def test_sms_validation_too_short(client: TestClient):
    # Less than 10 characters
    payload = {"input_type": "sms", "content": "Short"}
    response = client.post("/api/v1/analyses/text", json=payload)
    assert response.status_code == 422
    json_data = response.json()
    assert json_data["error"]["code"] == "CONTENT_TOO_SHORT"

def test_sms_validation_too_long(client: TestClient):
    # Exceeds 5000 characters
    payload = {"input_type": "sms", "content": "x" * 5001}
    response = client.post("/api/v1/analyses/text", json=payload)
    assert response.status_code == 422
    json_data = response.json()
    assert json_data["error"]["code"] == "CONTENT_TOO_LARGE"

def test_sms_validation_whitespace(client: TestClient):
    payload = {"input_type": "sms", "content": "      "}
    response = client.post("/api/v1/analyses/text", json=payload)
    assert response.status_code == 422
    json_data = response.json()
    assert json_data["error"]["code"] == "EMPTY_CONTENT"

def test_email_validation_missing_body(client: TestClient):
    payload = {"input_type": "email", "sender": "test@scam.com", "subject": "Urgent"}
    response = client.post("/api/v1/analyses/text", json=payload)
    assert response.status_code == 422
    json_data = response.json()
    # Pydantic validates that the required email body is missing
    assert json_data["error"]["code"] == "VALIDATION_ERROR"

def test_email_validation_too_short_body(client: TestClient):
    # Under 15 characters
    payload = {"input_type": "email", "body": "Short email body"}
    # Wait, "Short email body" is 16 chars! "Short body" is 10 chars.
    payload = {"input_type": "email", "body": "Short body"}
    response = client.post("/api/v1/analyses/text", json=payload)
    assert response.status_code == 422
    json_data = response.json()
    assert json_data["error"]["code"] == "CONTENT_TOO_SHORT"

def test_whatsapp_validation_valid(client: TestClient):
    payload = {"input_type": "whatsapp", "content": "Valid chat message context to analyze."}
    response = client.post("/api/v1/analyses/text", json=payload)
    assert response.status_code == 201
    json_data = response.json()
    assert json_data["status"] == "not_implemented"
    assert json_data["input_type"] == "whatsapp"
    assert json_data["prediction"] is None
