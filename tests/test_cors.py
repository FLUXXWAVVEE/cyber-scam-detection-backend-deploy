from fastapi.testclient import TestClient

def test_cors_allowed_origin(client: TestClient):
    headers = {
        "Origin": "http://localhost:3000",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "Content-Type, X-Request-ID"
    }
    # Test preflight
    response = client.options("/api/v1/health", headers=headers)
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert response.headers.get("access-control-allow-credentials") == "true"

def test_cors_disallowed_origin(client: TestClient):
    headers = {
        "Origin": "http://unauthorized-domain.com",
        "Access-Control-Request-Method": "POST"
    }
    response = client.options("/api/v1/health", headers=headers)
    # Disallowed domains will not return the access-control-allow-origin header or will fail preflight matching
    assert response.headers.get("access-control-allow-origin") is None
