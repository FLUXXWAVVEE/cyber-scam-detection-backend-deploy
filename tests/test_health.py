from fastapi.testclient import TestClient

def test_health_endpoint(client: TestClient):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    json_data = response.json()
    assert json_data["status"] == "ok"
    assert "service" in json_data
    assert "version" in json_data

def test_ready_endpoint_honesty(client: TestClient):
    response = client.get("/api/v1/ready")
    assert response.status_code == 200
    json_data = response.json()
    # Foundation items must be active
    assert json_data["api"] == "ready"
    assert json_data["validation"] == "ready"
    assert json_data["upload_handling"] == "ready"
    
    # AI and persistent database layers must honestly declare not_implemented or unavailable status
    assert json_data["ocr"] == "unavailable"
    assert json_data["nlp"] == "unavailable"
    assert json_data["ml"] == "unavailable"
    assert json_data["threat_intelligence"] == "unavailable"
    assert json_data["database"] in ("ready", "unavailable")
