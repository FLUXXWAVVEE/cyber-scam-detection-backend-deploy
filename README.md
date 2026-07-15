# Cyber Scam Detection and Awareness Platform - Backend Foundation

This is the backend foundation layer for the **Cyber Scam Detection and Awareness Platform**, implemented in **FastAPI** with structured logging, type safety, input validation, and clean interface boundaries for future AI and persistence components.

---

## 1. Current Phase Scope

This phase builds the **core backend foundation and API layer**. It does not perform actual scam detection, OCR, database storage, or user authentication. All planned but unimplemented features return clear unconfigured status codes and standard JSON errors. No fake intelligence or fake database rows are fabricated.

### Implemented Capabilities:
- **FastAPI Core App**: Clean startup/lifespan handlers, centralized Pydantic settings loading, and versioned routing.
- **API Routing**: Canonical routing prefix `/api/v1` and temporary `/api` compatibility wrappers with deprecation Warning headers.
- **Request Validation**: Separate endpoints validating text body lengths (`analyses/text`) and file size/MIME/magic-byte constraints (`analyses/screenshot`).
- **Observability**: Unique UUID request tracing via `X-Request-ID` propagated in logging contexts, response headers, and error bodies. Structured JSON logs excluding private PII data.
- **Secure Image Upload**: Validates image types by verifying magic bytes (PNG, JPEG, WebP) and manages temporary files contextually with auto-deletion in `finally` blocks.
- **Standardized Error System**: Custom exception mapper returning a unified payload structure: `{error: {code, message, request_id, details}}`.
- **System Diagnostics**: honest `/health` and `/ready` probes telling exactly which AI/database components are missing.
- **Mock-Free Unit Tests**: 24 unit tests running in a self-contained environment verifying validation, CORS rules, file structures, and orchestrator boundaries.

### Deferred Capabilities:
- **EasyOCR text extraction**: Abstracted behind `OCRServiceInterface`.
- **spaCy NLP tokenizer**: Abstracted behind `NLPServiceInterface`.
- **Scikit-learn Logistic Regression Model**: Abstracted behind `MLDetectionServiceInterface`.
- **VirusTotal and WHOIS Reputation checks**: Abstracted behind `ThreatIntelligenceServiceInterface`.
- **PostgreSQL Database Storage**: Abstracted behind `InMemoryAnalysisRepository` (development-only temporary memory cache).
- **Session Authentication / User Profile Management**: Returns `AUTH_NOT_IMPLEMENTED`.
- **Feedback persistence**: Returns `PERSISTENCE_NOT_IMPLEMENTED`.

---

## 2. Project File Structure

```
backend/
├── app/
│   ├── __init__.py
│   ├── main.py - Application instantiation, middlewares, CORS, and exception mappings
│   ├── core/
│   │   ├── config.py - Pydantic settings manager Loading env variables
│   │   ├── logging.py - Structured JSON logging formatter with PII redactions
│   │   ├── exceptions.py - Application exceptions catalog
│   │   ├── error_codes.py - Stable machine-readable error codes constants
│   │   └── security.py - Core sanitizers and URL checkers
│   ├── api/
│   │   ├── router.py - Router aggregator for canonical v1 and compatibility endpoints
│   │   └── v1/
│   │       ├── health.py - Liveness and readiness endpoints
│   │       ├── analyses.py - Separate text and screenshot submission handlers
│   │       ├── auth.py - Register/login stub endpoints (501 Not Implemented)
│   │       ├── feedback.py - User feedback stub endpoints (501 Not Implemented)
│   │       ├── users.py - User profile stub endpoints (501 Not Implemented)
│   │       └── admin.py - Admin dashboard stub endpoints (501 Not Implemented)
│   ├── schemas/
│   │   ├── common.py - Enums for InputTypes, AnalysisStatus, and ComponentStatusState
│   │   ├── error.py - Standard error schema models
│   │   ├── analysis.py - Analysis request models and report response models
│   │   ├── auth.py - Login/register request models
│   │   ├── feedback.py - Feedback submission schemas
│   │   └── user.py - User details response models
│   ├── services/
│   │   ├── orchestrator.py - Coordinates the pipeline evaluation
│   │   ├── in_memory_repository.py - Thread-safe cache caching transient scan sessions
│   │   ├── interfaces/ - Abstract class definitions for OCR, NLP, ML, Threat, Risk
│   │   └── unavailable/ - Concrete stubs returning unimplemented status codes
│   ├── middleware/
│   │   ├── request_id.py - Intercepts X-Request-ID headers or generates trace UUIDs
│   │   ├── request_logging.py - Logs HTTP method, path, status, and duration latency
│   │   └── security_headers.py - Browser security headers (nosniff, clickjacking prevention)
│   ├── utils/
│   │   ├── file_validation.py - Verifies MIME headers, size bounds, and magic bytes
│   │   └── temp_files.py - Managed temporary file context managers
│   └── dependencies/
│       └── services.py - Dependency injections for pipelines
├── tests/ - Test suite
│   ├── conftest.py
│   ├── test_health.py
│   ├── test_analysis_validation.py
│   ├── test_upload_validation.py
│   ├── test_errors.py
│   ├── test_request_id.py
│   ├── test_cors.py
│   └── test_orchestrator_contract.py
├── .env.example - Template for environment properties
├── .gitignore
├── requirements.txt - Package dependencies list
├── pyproject.toml - Pytest configuration settings
└── README.md - Documentation walkthrough
```

---

## 3. Installation & Local Run Setup

### Windows Development Setup (PowerShell / VS Code)

1. **Create Virtual Environment**:
   ```powershell
   python -m venv .venv
   ```

2. **Activate Environment**:
   ```powershell
   .venv\Scripts\Activate.ps1
   ```

3. **Install Requirements**:
   ```powershell
   pip install -r requirements.txt
   ```

4. **Setup Environment Variables**:
   Create a `.env` file in the root directory (based on `.env.example`):
   ```powershell
   Copy-Item .env.example .env
   ```

5. **Start Local Development Server**:
   ```powershell
   uvicorn app.main:app --reload --port 8000
   ```
   - API Server: `http://localhost:8000`
   - Interactive OpenAPI Swagger Docs: `http://localhost:8000/docs`
   - Readiness Health checks: `http://localhost:8000/api/v1/ready`

6. **Run Automated Unit Tests**:
   ```powershell
   pytest -v
   ```

---

## 4. Security & Privacy Controls
- **Magical Byte Signature Checks**: Image uploads check magic bytes to block masqueraded binary files.
- **Automatic Resource Cleanup**: Screenshot temp files are automatically deleted upon request execution completion (using `try/finally` context wrappers).
- **PII Leak Protection**: Logs redact values mapped to passwords, tokens, content bodies, and card entries.
- **Traceability**: Unique server-generated request IDs are injected in logs and header responses to enable clear debugging.
- **Secure Clickjacking Protections**: Clickjacking prevention headers are applied automatically to non-documentation endpoints.

---

## 5. Future AI and DB Integration Points
- **PostgreSQL Persistence**: Replace `InMemoryAnalysisRepository` in `app/dependencies/services.py` with a real database driver utilizing SQLAlchemy models.
- **EasyOCR Hook**: Update `ocr_service` in `dependencies/services.py` to instantiate a model execution class conforming to `OCRServiceInterface`.
- **spaCy / Scikit-learn Inference**: Inject your ML/NLP vectorizer classifier models into the orchestrator pipeline using the matching service interfaces.
