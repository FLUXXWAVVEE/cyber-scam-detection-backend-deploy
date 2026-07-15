from fastapi.testclient import TestClient

def test_request_id_generation_and_propagation(client: TestClient):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    # X-Request-ID must be present in response headers
    assert "X-Request-ID" in response.headers
    request_id = response.headers["X-Request-ID"]
    assert len(request_id) > 0

def test_request_id_custom_propagation(client: TestClient):
    custom_id = "test-custom-request-id-12345"
    headers = {"X-Request-ID": custom_id}
    response = client.get("/api/v1/health", headers=headers)
    assert response.status_code == 200
    assert "X-Request-ID" in response.headers
    # Propagated back exactly
    assert response.headers["X-Request-ID"] == custom_id
