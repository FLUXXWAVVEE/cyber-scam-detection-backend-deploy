from fastapi.testclient import TestClient

def test_centralized_error_format_validation(client: TestClient):
    # Invalid input type string
    payload = {"input_type": "invalid_channel", "content": "Valid message text content"}
    response = client.post("/api/v1/analyses/text", json=payload)
    assert response.status_code == 422
    
    json_data = response.json()
    assert "error" in json_data
    err = json_data["error"]
    assert "code" in err
    assert "message" in err
    assert "request_id" in err
    assert "details" in err
    
    # Matches normalized type constants
    assert err["code"] == "INVALID_INPUT_TYPE"
    assert len(err["request_id"]) > 0

def test_centralized_error_auth_invalid(client: TestClient):
    payload = {"email": "nonexistent@test.com", "password": "wrongpassword"}
    response = client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == 401
    
    json_data = response.json()
    assert "error" in json_data
    err = json_data["error"]
    assert err["code"] == "INVALID_CREDENTIALS"
    assert "request_id" in err
