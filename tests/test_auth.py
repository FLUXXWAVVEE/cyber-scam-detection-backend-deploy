import pytest
import uuid
from datetime import datetime, timezone, timedelta
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient

from app.db.models import Base
from app.db.session import get_db
from app.main import app
from app.db.models.user import User
from app.db.models.user_session import UserSession
from app.db.models.analysis import Analysis
from app.core.config import settings
from app.services.auth import hash_password
from app.schemas.common import InputType, AnalysisStatus, ComponentStatusState
from app.schemas.analysis import AnalysisResponse, ThreatIntelReport

from sqlalchemy.pool import StaticPool

from app.utils.rate_limit import limiter

TEST_DB_URL = "sqlite:///:memory:"

@pytest.fixture(autouse=True)
def clear_rate_limiter():
    limiter.clear()
    yield
    limiter.clear()

@pytest.fixture(name="db_session")
def fixture_db_session():
    """Provides a clean, isolated in-memory SQLite database session."""
    original_persist = settings.PERSIST_RAW_ANALYSIS_TEXT
    settings.PERSIST_RAW_ANALYSIS_TEXT = True
    
    engine = create_engine(
        TEST_DB_URL,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)
        settings.PERSIST_RAW_ANALYSIS_TEXT = original_persist

@pytest.fixture(name="client")
def fixture_client(db_session):
    """Provides a FastAPI test client with database dependency overrides."""
    def override_get_db():
        try:
            yield db_session
        finally:
            pass
            
    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.pop(get_db, None)

def test_registration_flow(client):
    # 1. Success Registration
    reg_payload = {
        "name": "Jane Doe",
        "email": "JANE.DOE@example.com ", # Intentional casing/whitespace
        "password": "securepassword123"
    }
    res = client.post("/api/v1/auth/register", json=reg_payload)
    assert res.status_code == 201
    data = res.json()
    assert data["email"] == "jane.doe@example.com" # Normalization verified
    assert data["full_name"] == "Jane Doe"
    assert "id" in data
    assert data["role"] == "user"

    # 2. Duplicate Registration
    res_dup = client.post("/api/v1/auth/register", json=reg_payload)
    assert res_dup.status_code == 409
    assert res_dup.json()["error"]["code"] == "EMAIL_ALREADY_REGISTERED"

def test_login_flow_success_and_fail(client):
    # Register user first
    reg_payload = {
        "name": "Jane Doe",
        "email": "jane@example.com",
        "password": "securepassword123"
    }
    client.post("/api/v1/auth/register", json=reg_payload)

    # 1. Login Failure (Wrong password)
    login_payload = {
        "email": "jane@example.com",
        "password": "wrongpassword"
    }
    res_fail = client.post("/api/v1/auth/login", json=login_payload)
    assert res_fail.status_code == 401
    assert res_fail.json()["error"]["code"] == "INVALID_CREDENTIALS"

    # 2. Login Success
    login_payload["password"] = "securepassword123"
    res_success = client.post("/api/v1/auth/login", json=login_payload)
    assert res_success.status_code == 200
    data = res_success.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert data["user"]["email"] == "jane@example.com"

    # Verify refresh token cookie is set
    set_cookie = res_success.headers.get("set-cookie", "")
    assert "refresh_token=" in set_cookie
    assert "httponly" in set_cookie.lower()
    assert "samesite=lax" in set_cookie.lower()

def test_token_refresh_rotation(client, db_session):
    # Register and Login
    reg_payload = {
        "name": "Jane Doe",
        "email": "jane@example.com",
        "password": "securepassword123"
    }
    client.post("/api/v1/auth/register", json=reg_payload)
    login_res = client.post("/api/v1/auth/login", json={
        "email": "jane@example.com",
        "password": "securepassword123"
    })
    
    initial_cookie = login_res.cookies.get("refresh_token")
    
    # 1. Successful Refresh rotation
    refresh_res = client.post("/api/v1/auth/refresh")
    assert refresh_res.status_code == 200
    refresh_data = refresh_res.json()
    assert "access_token" in refresh_data
    
    new_cookie = refresh_res.cookies.get("refresh_token")
    assert new_cookie != initial_cookie # Rotated plaintext cookie verified

    # 2. Replay protection (Old token should fail)
    # Restore the old cookie in request manually
    client.cookies.set("refresh_token", initial_cookie, path="/api/v1/auth")
    replay_res = client.post("/api/v1/auth/refresh")
    assert replay_res.status_code == 401
    assert replay_res.json()["error"]["code"] == "SESSION_EXPIRED"

def test_logout_session_termination(client, db_session):
    # Register and Login
    client.post("/api/v1/auth/register", json={
        "name": "Jane", "email": "jane@example.com", "password": "password123"
    })
    login_res = client.post("/api/v1/auth/login", json={
        "email": "jane@example.com", "password": "password123"
    })
    assert "refresh_token" in login_res.cookies
    
    # Logout
    logout_res = client.post("/api/v1/auth/logout")
    assert logout_res.status_code == 200
    assert logout_res.json() == {"status": "success"}

    # Cookie should be deleted/invalidated
    # Wait, the response delete_cookie sends Max-Age=0
    # Let's check that refresh fails now
    refresh_res = client.post("/api/v1/auth/refresh")
    assert refresh_res.status_code == 401

def test_logout_all_devices(client, db_session):
    # Register, login twice (simulating two sessions)
    client.post("/api/v1/auth/register", json={
        "name": "Jane", "email": "jane@example.com", "password": "password123"
    })
    
    # Session 1
    login_res1 = client.post("/api/v1/auth/login", json={
        "email": "jane@example.com", "password": "password123"
    })
    cookie1 = login_res1.cookies.get("refresh_token")
    
    # Session 2
    login_res2 = client.post("/api/v1/auth/login", json={
        "email": "jane@example.com", "password": "password123"
    })
    cookie2 = login_res2.cookies.get("refresh_token")
    access_token2 = login_res2.json()["access_token"]

    # Logout All Devices (using session 2 access token)
    headers = {"Authorization": f"Bearer {access_token2}"}
    logout_all_res = client.post("/api/v1/auth/logout-all", headers=headers)
    assert logout_all_res.status_code == 200

    # Ensure both sessions fail to refresh now
    client.cookies.set("refresh_token", cookie1, path="/api/v1/auth")
    res1 = client.post("/api/v1/auth/refresh")
    assert res1.status_code == 401

    client.cookies.set("refresh_token", cookie2, path="/api/v1/auth")
    res2 = client.post("/api/v1/auth/refresh")
    assert res2.status_code == 401

def test_ownership_isolation(client, db_session):
    # Create two users
    client.post("/api/v1/auth/register", json={
        "name": "User A", "email": "usera@example.com", "password": "password123"
    })
    client.post("/api/v1/auth/register", json={
        "name": "User B", "email": "userb@example.com", "password": "password123"
    })

    # Log in User A
    login_a = client.post("/api/v1/auth/login", json={
        "email": "usera@example.com", "password": "password123"
    })
    token_a = login_a.json()["access_token"]
    
    # Log in User B
    login_b = client.post("/api/v1/auth/login", json={
        "email": "userb@example.com", "password": "password123"
    })
    token_b = login_b.json()["access_token"]

    # 1. User A submits a scan
    headers_a = {"Authorization": f"Bearer {token_a}"}
    scan_res = client.post("/api/v1/analyses/text", headers=headers_a, json={
        "input_type": "sms",
        "content": "This is a private message only for user A."
    })
    assert scan_res.status_code == 201
    analysis_id = scan_res.json()["analysis_id"]

    # 2. User A retrieves own scan
    get_a_res = client.get(f"/api/v1/analyses/{analysis_id}", headers=headers_a)
    assert get_a_res.status_code == 200
    assert get_a_res.json()["extracted_text"] == "This is a private message only for user A."

    # 3. User B retrieves User A's scan (Ownership boundary check)
    headers_b = {"Authorization": f"Bearer {token_b}"}
    get_b_res = client.get(f"/api/v1/analyses/{analysis_id}", headers=headers_b)
    assert get_b_res.status_code == 404 # Non-enumerating error verified!

    # 4. Anonymous scan — Phase 3.2: anonymous scans are retrievable by anyone with the analysis_id
    # (The frontend submits scans without authentication and then retrieves the result by ID)
    anon_scan = client.post("/api/v1/analyses/text", json={
        "input_type": "sms",
        "content": "This is an anonymous scan submitted by no one."
    })
    anon_id = anon_scan.json()["analysis_id"]
    
    anon_get = client.get(f"/api/v1/analyses/{anon_id}")
    assert anon_get.status_code == 200  # Anonymous scans are publicly accessible by ID

def test_admin_authorization(client, db_session):
    # Create normal user
    client.post("/api/v1/auth/register", json={
        "name": "Jane", "email": "jane@example.com", "password": "password123"
    })
    login_u = client.post("/api/v1/auth/login", json={
        "email": "jane@example.com", "password": "password123"
    })
    token_u = login_u.json()["access_token"]

    # Create admin user manually in DB
    admin_uuid = uuid.uuid4()
    admin_user = User(
        id=admin_uuid,
        email="admin@example.com",
        password_hash=hash_password("adminpassword123"),
        full_name="Admin User",
        role="admin",
        is_active=True,
        is_verified=True
    )
    db_session.add(admin_user)
    db_session.commit()

    # Log in Admin
    login_a = client.post("/api/v1/auth/login", json={
        "email": "admin@example.com",
        "password": "adminpassword123"
    })
    token_a = login_a.json()["access_token"]

    # 1. Normal user attempts admin summary (Forbidden)
    headers_u = {"Authorization": f"Bearer {token_u}"}
    res_u = client.get("/api/v1/admin/summary", headers=headers_u)
    assert res_u.status_code == 403
    assert res_u.json()["error"]["code"] == "ADMIN_REQUIRED"

    # 2. Admin retrieves summary
    headers_a = {"Authorization": f"Bearer {token_a}"}
    res_a = client.get("/api/v1/admin/summary", headers=headers_a)
    assert res_a.status_code == 200
    data = res_a.json()
    assert "total_volume" in data
    assert "system_status" in data
    assert data["system_status"]["fastapi_server"] == "online"

def test_rate_limiting_login(client):
    # Trigger login throttling
    payload = {"email": "throttle@test.com", "password": "pass"}
    for _ in range(5):
        client.post("/api/v1/auth/login", json=payload)
        
    # 6th request triggers rate limit
    res_limit = client.post("/api/v1/auth/login", json=payload)
    assert res_limit.status_code == 429
    assert res_limit.headers.get("Retry-After") is not None
    assert res_limit.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
