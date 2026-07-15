import os
import sys
import pytest

# Add project root directory to path to support clean absolute imports in tests
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# Force DATABASE_URL to be empty for standard unit tests to prevent hitting the production database.
# This ensures that the app-under-test initializes its session engine using the local SQLite fallback.
# Postgres-specific integration tests will bypass this by using TEST_DATABASE_URL explicitly.
os.environ["DATABASE_URL"] = ""
os.environ["JWT_SECRET_KEY"] = "test_secret_only_for_unit_testing_32_chars"
os.environ["OCR_ENABLED"] = "False"
os.environ["NLP_ENABLED"] = "False"
os.environ["ML_ENABLED"] = "False"
os.environ["THREAT_INTELLIGENCE_ENABLED"] = "False"

from app.main import app
from fastapi.testclient import TestClient

@pytest.fixture(scope="module")
def client():
    """Provides a synchronous FastAPI TestClient instance."""
    with TestClient(app) as c:
        yield c
