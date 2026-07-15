import io
from fastapi.testclient import TestClient

def test_screenshot_validation_missing_file(client: TestClient):
    response = client.post("/api/v1/analyses/screenshot")
    # FastAPI returns 422 for missing parameters
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"

def test_screenshot_validation_empty_file(client: TestClient):
    # Empty file (0 bytes)
    file_payload = {"file": ("empty.png", b"", "image/png")}
    response = client.post("/api/v1/analyses/screenshot", files=file_payload)
    assert response.status_code == 400
    json_data = response.json()
    assert json_data["error"]["code"] == "EMPTY_FILE"

def test_screenshot_validation_unsupported_mime(client: TestClient):
    file_payload = {"file": ("document.txt", b"hello content", "text/plain")}
    response = client.post("/api/v1/analyses/screenshot", files=file_payload)
    assert response.status_code == 415
    json_data = response.json()
    assert json_data["error"]["code"] == "UNSUPPORTED_FILE_TYPE"

def test_screenshot_validation_corrupted_signature(client: TestClient):
    # Sends valid MIME type header, but content starts with text instead of PNG magic bytes
    file_payload = {"file": ("fake.png", b"not-a-png-file-content", "image/png")}
    response = client.post("/api/v1/analyses/screenshot", files=file_payload)
    assert response.status_code == 415
    json_data = response.json()
    assert json_data["error"]["code"] == "INVALID_FILE_CONTENT"

def test_screenshot_validation_valid_png_signature(client: TestClient):
    # PNG signature bytes: 89 50 4E 47 0D 0A 1A 0A
    valid_png_bytes = b"\x89PNG\r\n\x1a\n" + b"extra-dummy-data"
    file_payload = {"file": ("test.png", valid_png_bytes, "image/png")}
    response = client.post("/api/v1/analyses/screenshot", files=file_payload)
    assert response.status_code == 201
    json_data = response.json()
    assert json_data["status"] == "not_implemented"
    assert json_data["input_type"] == "screenshot"

def test_screenshot_validation_valid_jpeg_signature(client: TestClient):
    # JPEG signature bytes: FF D8 FF
    valid_jpg_bytes = b"\xff\xd8\xff\xe0" + b"extra-dummy-data"
    file_payload = {"file": ("test.jpg", valid_jpg_bytes, "image/jpeg")}
    response = client.post("/api/v1/analyses/screenshot", files=file_payload)
    assert response.status_code == 201
    json_data = response.json()
    assert json_data["status"] == "not_implemented"

def test_screenshot_validation_valid_webp_signature(client: TestClient):
    # WebP: RIFFxxxxWEBP
    valid_webp_bytes = b"RIFF\x00\x00\x00\x00WEBPvp8"
    file_payload = {"file": ("test.webp", valid_webp_bytes, "image/webp")}
    response = client.post("/api/v1/analyses/screenshot", files=file_payload)
    assert response.status_code == 201
    json_data = response.json()
    assert json_data["status"] == "not_implemented"
