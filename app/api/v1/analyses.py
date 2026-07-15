import os
from typing import List, Optional
from fastapi import APIRouter, Depends, File, Form, UploadFile, Request, status

from app.schemas.analysis import AnalysisResponse, TextAnalysisRequest, ScanTextRequest, ScanUrlRequest
from app.schemas.common import InputType
from app.core.exceptions import (
    ResourceNotFoundException, InvalidInputException,
    FileValidationError, AppException
)
from app.core.error_codes import ErrorCode
from app.core.logging import get_logger
from app.utils.file_validation import validate_image_upload, validate_magic_bytes
from app.utils.temp_files import managed_temp_file
from app.dependencies.services import get_orchestrator, get_analysis_repository
from app.dependencies.auth import get_optional_current_user, require_authenticated_user
from app.services.orchestrator import AnalysisOrchestrator
from app.repositories.interface import AnalysisRepositoryInterface
from app.db.models.user import User

router = APIRouter()
logger = get_logger("app.api.v1.analyses")

def _process_text_scan(
    input_type: InputType,
    content: str,
    sender: Optional[str],
    subject: Optional[str],
    request: Request,
    orchestrator: AnalysisOrchestrator,
    repo: AnalysisRepositoryInterface,
    user_id_str: Optional[str]
) -> AnalysisResponse:
    request_id = getattr(request.state, "request_id", "unknown")
    
    # Run orchestrator
    response = orchestrator.analyze(
        input_type=input_type,
        request_id=request_id,
        content=content,
        sender=sender,
        subject=subject
    )
    
    generated_id = response.analysis_id
    logger.info(
        "[Debug Flow] Request ID: %s | Generated Analysis ID: %s",
        request_id, generated_id
    )
    
    logger.info(
        "[Persistence] Persisting text analysis %s for user=%s.",
        generated_id, user_id_str or "anonymous",
    )
    
    try:
        repo.save(
            analysis=response,
            sender=sender,
            subject=subject,
            user_id=user_id_str
        )
        logger.info(
            "[Debug Flow] Request ID: %s | Persisted Analysis ID: %s | Returned Analysis ID: %s",
            request_id, generated_id, generated_id
        )
    except Exception as e:
        logger.error(
            "[Persistence] Failed to persist analysis %s: %s", generated_id, str(e)
        )
        raise AppException(
            code=ErrorCode.DATABASE_OPERATION_FAILED,
            message="Analysis completed but could not be persisted. Please retry.",
            status_code=500,
        )
        
    response.user_id = user_id_str
    return response

@router.post(
    "/analyses/text",
    response_model=AnalysisResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Validate and analyze text content (SMS, Email, WhatsApp)",
    tags=["Analysis Management"]
)
def analyze_text(
    payload: TextAnalysisRequest,
    request: Request,
    orchestrator: AnalysisOrchestrator = Depends(get_orchestrator),
    repo: AnalysisRepositoryInterface = Depends(get_analysis_repository),
    current_user: Optional[User] = Depends(get_optional_current_user)
) -> AnalysisResponse:
    """Synchronously validates text structure constraints.
    Downstream scam analysis returns unconfigured status boundaries.
    """
    user_id_str = str(current_user.id) if current_user else None
    return _process_text_scan(
        input_type=payload.input_type,
        content=payload.content or payload.body,
        sender=payload.sender,
        subject=payload.subject,
        request=request,
        orchestrator=orchestrator,
        repo=repo,
        user_id_str=user_id_str
    )


@router.post(
    "/analyses/screenshot",
    response_model=AnalysisResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Validate and scan image screenshots",
    tags=["Analysis Management"]
)
async def analyze_screenshot(
    request: Request,
    file: UploadFile = File(..., description="Target screenshot image (PNG, JPEG, WebP)"),
    orchestrator: AnalysisOrchestrator = Depends(get_orchestrator),
    repo: AnalysisRepositoryInterface = Depends(get_analysis_repository),
    current_user: Optional[User] = Depends(get_optional_current_user)
) -> AnalysisResponse:
    """Verifies file formats, headers, and magic byte signatures synchronously.
    Saves to safe temporary storage. OCR engine returns unconfigured status codes.
    """
    request_id = getattr(request.state, "request_id", "unknown")
    user_id_str = str(current_user.id) if current_user else None
    
    # 1. Inspect Content Type
    content_type = file.content_type or ""
    
    # Read first block of bytes to get file size and verify magic bytes
    try:
        content = await file.read()
    except Exception as e:
        logger.error(f"Failed to read file stream: {str(e)}", extra={"request_id": request_id})
        raise InvalidInputException("Failed to process uploaded file stream.", ErrorCode.INVALID_REQUEST)
        
    # 2. Check limits and magic bytes
    validate_image_upload(len(content), content_type)
    detected_mime = validate_magic_bytes(content)
    
    orig_name = os.path.basename(file.filename or "")
    if orig_name:
        suffix = f"_{orig_name}"
    else:
        suffix = ".png"
        if detected_mime == "image/jpeg":
            suffix = ".jpg"
        elif detected_mime == "image/webp":
            suffix = ".webp"
        
    # 3. Create context-managed temporary file
    with managed_temp_file(content, suffix=suffix) as temp_path:
        response = orchestrator.analyze(
            input_type=InputType.SCREENSHOT,
            request_id=request_id,
            file_path=temp_path
        )
        
    # Save to database repository with owner assignment
    repo.save(analysis=response, user_id=user_id_str)
    
    response.user_id = user_id_str
    return response

@router.get(
    "/analyses/{analysis_id}",
    response_model=AnalysisResponse,
    summary="Retrieve details of a completed scan",
    tags=["Analysis Management"]
)
def get_analysis(
    analysis_id: str,
    request: Request,
    repo: AnalysisRepositoryInterface = Depends(get_analysis_repository),
    current_user: Optional[User] = Depends(get_optional_current_user)
) -> AnalysisResponse:
    """Fetches details of an analysis report by transaction UUID.

    Access policy:
    - Anonymous analyses (no user_id) are accessible by anyone with the analysis_id.
    - Authenticated analyses are only accessible to the owning user.
    - Authenticated users cannot access other users' analyses (returns 404).
    """
    request_id = getattr(request.state, "request_id", "unknown")
    logger.info(
        "[Debug Flow] Request ID: %s | GET Requested Analysis ID: %s",
        request_id, analysis_id
    )
    logger.info(
        "[Retrieval] GET /analyses/%s | caller=%s",
        analysis_id,
        str(current_user.id) if current_user else "anonymous",
    )

    report = repo.get_by_id(analysis_id)
    if not report:
        logger.warning(
            "[Debug Flow] Request ID: %s | Repository Lookup ID: %s -> Database Result: NOT FOUND",
            request_id, analysis_id
        )
        logger.warning(
            "[Retrieval] Analysis %s not found in repository.", analysis_id
        )
        raise ResourceNotFoundException(f"Scan session '{analysis_id}' was not found.")

    logger.info(
        "[Debug Flow] Request ID: %s | Repository Lookup ID: %s -> Database Result ID: %s | Domain: %s",
        request_id, analysis_id, report.analysis_id, report.prediction_domain
    )

    # If the report belongs to a specific user, enforce ownership isolation
    if report.user_id:
        if not current_user or str(current_user.id) != report.user_id:
            logger.warning(
                "[Retrieval] Unauthorized lookup of owned analysis %s by caller=%s.",
                analysis_id,
                str(current_user.id) if current_user else "anonymous",
            )
            raise ResourceNotFoundException(f"Scan session '{analysis_id}' was not found.")

    logger.info(
        "[Retrieval] Successfully returned analysis %s | domain=%s | prediction=%s.",
        analysis_id, report.prediction_domain, report.prediction,
    )
    return report

@router.get(
    "/analyses",
    response_model=List[AnalysisResponse],
    summary="List analysis history",
    tags=["Analysis Management"]
)
def list_analyses(
    limit: int = 20,
    offset: int = 0,
    repo: AnalysisRepositoryInterface = Depends(get_analysis_repository),
    current_user: User = Depends(require_authenticated_user)
) -> List[AnalysisResponse]:
    """Retrieves the scan history records for the authenticated user, sorted by date descending."""
    return repo.list_all(limit=limit, offset=offset, user_id=str(current_user.id))

@router.get(
    "/dashboard/summary",
    summary="Get user dashboard summary metrics",
    tags=["Analysis Management"]
)
def get_dashboard_summary(
    repo: AnalysisRepositoryInterface = Depends(get_analysis_repository),
    current_user: User = Depends(require_authenticated_user)
) -> dict:
    """Computes total count metrics dynamically for the authenticated user."""
    return repo.get_dashboard_summary(user_id=str(current_user.id))

@router.post(
    "/scan/text",
    response_model=AnalysisResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Scan plain text content dynamically",
    tags=["Analysis Management"]
)
def scan_text(
    payload: ScanTextRequest,
    request: Request,
    orchestrator: AnalysisOrchestrator = Depends(get_orchestrator),
    repo: AnalysisRepositoryInterface = Depends(get_analysis_repository),
    current_user: Optional[User] = Depends(get_optional_current_user)
) -> AnalysisResponse:
    user_id_str = str(current_user.id) if current_user else None
    return _process_text_scan(
        input_type=InputType.SMS,
        content=payload.content,
        sender=payload.sender,
        subject=payload.subject,
        request=request,
        orchestrator=orchestrator,
        repo=repo,
        user_id_str=user_id_str
    )


@router.post(
    "/scan/url",
    response_model=AnalysisResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Scan URL links",
    tags=["Analysis Management"]
)
def scan_url(
    payload: ScanUrlRequest,
    request: Request,
    orchestrator: AnalysisOrchestrator = Depends(get_orchestrator),
    repo: AnalysisRepositoryInterface = Depends(get_analysis_repository),
    current_user: Optional[User] = Depends(get_optional_current_user)
) -> AnalysisResponse:
    request_id = getattr(request.state, "request_id", "unknown")
    user_id_str = str(current_user.id) if current_user else None

    response = orchestrator.analyze(
        input_type=InputType.URL,
        request_id=request_id,
        content=payload.url
    )

    logger.info(
        "[Persistence] Persisting scan/url analysis %s for user=%s.",
        response.analysis_id, user_id_str or "anonymous",
    )
    try:
        repo.save(analysis=response, user_id=user_id_str)
    except Exception as e:
        logger.error(
            "[Persistence] Failed to persist URL analysis %s: %s", response.analysis_id, str(e)
        )
        raise AppException(
            code=ErrorCode.DATABASE_OPERATION_FAILED,
            message="Analysis completed but could not be persisted. Please retry.",
            status_code=500,
        )
    response.user_id = user_id_str
    return response

@router.post(
    "/scan/image",
    response_model=AnalysisResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Scan uploaded image screenshots",
    tags=["Analysis Management"]
)
async def scan_image(
    request: Request,
    file: UploadFile = File(..., description="Target image file (PNG, JPEG, WebP)"),
    orchestrator: AnalysisOrchestrator = Depends(get_orchestrator),
    repo: AnalysisRepositoryInterface = Depends(get_analysis_repository),
    current_user: Optional[User] = Depends(get_optional_current_user)
) -> AnalysisResponse:
    request_id = getattr(request.state, "request_id", "unknown")
    user_id_str = str(current_user.id) if current_user else None
    
    content_type = file.content_type or ""
    logger.info(f"DEBUG scan_image upload: file.filename='{file.filename}'")
    try:
        content = await file.read()
    except Exception as e:
        logger.error(f"Failed to read image stream: {str(e)}", extra={"request_id": request_id})
        raise InvalidInputException("Failed to process uploaded file stream.", ErrorCode.INVALID_REQUEST)
        
    validate_image_upload(len(content), content_type)
    detected_mime = validate_magic_bytes(content)
    
    orig_name = os.path.basename(file.filename or "")
    if orig_name:
        suffix = f"_{orig_name}"
    else:
        suffix = ".png"
        if detected_mime == "image/jpeg":
            suffix = ".jpg"
        elif detected_mime == "image/webp":
            suffix = ".webp"
        
    with managed_temp_file(content, suffix=suffix) as temp_path:
        response = orchestrator.analyze(
            input_type=InputType.SCREENSHOT,
            request_id=request_id,
            file_path=temp_path
        )
        
    repo.save(analysis=response, user_id=user_id_str)
    response.user_id = user_id_str
    return response

@router.post(
    "/scan/email",
    response_model=AnalysisResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Scan uploaded email message files (.eml)",
    tags=["Analysis Management"]
)
async def scan_email(
    request: Request,
    file: UploadFile = File(..., description="RFC-compliant EML file"),
    orchestrator: AnalysisOrchestrator = Depends(get_orchestrator),
    repo: AnalysisRepositoryInterface = Depends(get_analysis_repository),
    current_user: Optional[User] = Depends(get_optional_current_user)
) -> AnalysisResponse:
    request_id = getattr(request.state, "request_id", "unknown")
    user_id_str = str(current_user.id) if current_user else None
    
    try:
        content = await file.read()
    except Exception as e:
        logger.error(f"Failed to read EML file: {str(e)}", extra={"request_id": request_id})
        raise InvalidInputException("Failed to process EML file upload.", ErrorCode.INVALID_REQUEST)
        
    with managed_temp_file(content, suffix=".eml") as temp_path:
        response = orchestrator.analyze(
            input_type=InputType.EMAIL,
            request_id=request_id,
            file_path=temp_path
        )
        
    repo.save(analysis=response, user_id=user_id_str)
    response.user_id = user_id_str
    return response

@router.post(
    "/scan/file",
    response_model=AnalysisResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Unified scan for files (EML, Screenshot, or Text)",
    tags=["Analysis Management"]
)
async def scan_file(
    request: Request,
    file: UploadFile = File(..., description="Uploaded file scan target"),
    orchestrator: AnalysisOrchestrator = Depends(get_orchestrator),
    repo: AnalysisRepositoryInterface = Depends(get_analysis_repository),
    current_user: Optional[User] = Depends(get_optional_current_user)
) -> AnalysisResponse:
    request_id = getattr(request.state, "request_id", "unknown")
    user_id_str = str(current_user.id) if current_user else None
    
    filename = file.filename or ""
    try:
        content = await file.read()
    except Exception as e:
        logger.error(f"Failed to read file target: {str(e)}", extra={"request_id": request_id})
        raise InvalidInputException("Failed to process file upload.", ErrorCode.INVALID_REQUEST)
        
    if filename.lower().endswith(".eml"):
        input_type = InputType.EMAIL
        suffix = f"_{os.path.basename(filename)}"
    elif filename.lower().endswith((".png", ".jpg", ".jpeg", ".webp")):
        input_type = InputType.SCREENSHOT
        suffix = f"_{os.path.basename(filename)}"
    elif filename.lower().endswith((".pdf", ".apk", ".zip", ".docx", ".exe")):
        import hashlib
        file_hash = hashlib.sha256(content).hexdigest()
        text_content = f"Binary File: {filename} (SHA-256: {file_hash})"
        response = orchestrator.analyze(
            input_type=InputType.SMS,
            request_id=request_id,
            content=text_content,
            file_hash=file_hash
        )
        repo.save(analysis=response, user_id=user_id_str)
        response.user_id = user_id_str
        return response
    else:
        # Fallback to plain text scan
        text_content = content.decode("utf-8", errors="ignore")
        response = orchestrator.analyze(
            input_type=InputType.SMS,
            request_id=request_id,
            content=text_content
        )
        repo.save(analysis=response, user_id=user_id_str)
        response.user_id = user_id_str
        return response
        
    with managed_temp_file(content, suffix=suffix) as temp_path:
        response = orchestrator.analyze(
            input_type=input_type,
            request_id=request_id,
            file_path=temp_path
        )
        
    repo.save(analysis=response, user_id=user_id_str)
    response.user_id = user_id_str
    return response
