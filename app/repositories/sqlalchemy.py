import uuid
import json
import logging
from typing import List, Optional
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from sqlalchemy import select, func
from sqlalchemy.exc import SQLAlchemyError
from app.core.config import settings

from app.repositories.interface import AnalysisRepositoryInterface
from app.schemas.analysis import (
    AnalysisResponse, IndicatorMatch, ThreatIntelReport,
    ThreatProviderDetail, ThreatUrlDetail
)
from app.schemas.common import InputType, AnalysisStatus, ComponentStatusState
from app.db.models.analysis import Analysis
from app.db.models.analysis_input import AnalysisInput
from app.db.models.component_status import AnalysisComponentStatus
from app.db.models.feedback import Feedback
from app.db.models.user import User
from app.db.models.user_session import UserSession
from app.db.models.extracted_url import ExtractedUrl
from app.db.models.threat_intelligence import ThreatIntelligenceResult
from app.core.exceptions import AppException, ResourceNotFoundException, DatabaseOperationFailed
from app.core.error_codes import ErrorCode

logger = logging.getLogger("app.repositories.sqlalchemy")

class SQLAlchemyAnalysisRepository(AnalysisRepositoryInterface):
    """SQLAlchemy 2.x implementation of AnalysisRepositoryInterface."""

    def __init__(self, db: Session):
        self.db = db

    def _db_to_response(self, db_analysis: Analysis) -> AnalysisResponse:
        comp_statuses = {}
        for cs in db_analysis.component_statuses:
            comp_statuses[cs.component_name] = ComponentStatusState(cs.status)

        def _load_json_list(raw: Optional[str]) -> list:
            if not raw:
                return []
            try:
                return json.loads(raw)
            except (ValueError, TypeError):
                return []

        def _load_json_dict(raw: Optional[str]) -> dict:
            if not raw:
                return {}
            try:
                return json.loads(raw)
            except (ValueError, TypeError):
                return {}

        # Reconstruct threat intelligence
        threat_intel_status = comp_statuses.get("threat_intelligence", ComponentStatusState.UNAVAILABLE)
        
        providers = {}
        for ti_res in db_analysis.threat_intelligence_results:
            details = ti_res.response_metadata if ti_res.response_metadata else {}
            if isinstance(details, dict):
                # Ensure we strip raw_response keys to clean metadata
                for target, metrics in list(details.items()):
                    if isinstance(metrics, dict) and "raw_response" in metrics:
                        metrics.pop("raw_response", None)
            providers[ti_res.provider] = ThreatProviderDetail(
                status=ComponentStatusState(ti_res.status),
                details=details
            )
            
        urls_list = []
        for db_url in db_analysis.extracted_urls:
            vt_malicious = None
            whois_age = None
            whois_status = "ACTIVE"
            
            vt_detail = providers.get("virustotal")
            if vt_detail and vt_detail.details and db_url.url in vt_detail.details:
                vt_malicious = vt_detail.details[db_url.url].get("malicious_count")
                
            whois_detail = providers.get("whois")
            if whois_detail and whois_detail.details and db_url.url in whois_detail.details:
                whois_age = whois_detail.details[db_url.url].get("domain_age_days")
                whois_status = whois_detail.details[db_url.url].get("whois_status", "ACTIVE")
                
            urls_list.append(
                ThreatUrlDetail(
                    url=db_url.url,
                    domain_age_days=whois_age,
                    virustotal_malicious_count=vt_malicious,
                    whois_status=whois_status
                )
            )

        threat_intelligence = ThreatIntelReport(
            status=threat_intel_status,
            providers=providers,
            urls=urls_list
        )

        return AnalysisResponse(
            analysis_id=str(db_analysis.id),
            request_id=str(db_analysis.request_id) if db_analysis.request_id else "unknown",
            status=AnalysisStatus(db_analysis.status),
            input_type=InputType(db_analysis.input_type),
            user_id=str(db_analysis.user_id) if db_analysis.user_id else None,
            prediction=db_analysis.prediction,
            risk_level=db_analysis.risk_level,
            risk_score=db_analysis.risk_score,
            ml_confidence=db_analysis.ml_confidence,
            indicator_score=db_analysis.indicator_score,
            threat_score=db_analysis.threat_score,
            ocr_confidence=db_analysis.ocr_confidence,
            summary=db_analysis.summary or "No indicators detected.",
            indicators=[],
            threat_intelligence=threat_intelligence,
            extracted_text=db_analysis.analysis_input.text_content if db_analysis.analysis_input else None,
            recommendations=_load_json_list(db_analysis.recommendations_json),
            warnings=[],
            component_statuses=comp_statuses,
            created_at=db_analysis.created_at,
            is_mock=db_analysis.is_mock,
            # Phase 3 runtime inference fields
            prediction_domain=db_analysis.prediction_domain,
            model_version=db_analysis.model_version,
            experiment_id=db_analysis.experiment_id,
            qr_payload=db_analysis.qr_payload,
            reasons=_load_json_list(db_analysis.reasons_json),
            risk_contributors=_load_json_list(db_analysis.risk_contributors_json),
            weights_used=_load_json_dict(db_analysis.weights_used_json),
        )

    def save(
        self,
        analysis: AnalysisResponse,
        sender: Optional[str] = None,
        subject: Optional[str] = None,
        user_id: Optional[str] = None
    ) -> None:
        try:
            # Resolve analysis UUID
            analysis_uuid = uuid.UUID(analysis.analysis_id)

            # Resolve request_id — may be a plain string (not always a UUID)
            request_uuid: Optional[uuid.UUID] = None
            if analysis.request_id and analysis.request_id != "unknown":
                try:
                    request_uuid = uuid.UUID(analysis.request_id)
                except ValueError:
                    logger.warning(
                        f"[Persistence] request_id '{analysis.request_id}' is not a valid UUID — "
                        "storing NULL in request_id column."
                    )

            # Resolve user_id — may be an invalid UUID string
            user_uuid: Optional[uuid.UUID] = None
            if user_id:
                try:
                    user_uuid = uuid.UUID(user_id)
                except ValueError:
                    logger.warning(
                        f"[Persistence] user_id '{user_id}' is not a valid UUID — "
                        "storing NULL in user_id column."
                    )

            logger.info(
                "[Persistence] Saving analysis %s | domain=%s | model=%s | experiment=%s "
                "| prediction=%s | risk=%s (%s) | user=%s",
                analysis.analysis_id,
                analysis.prediction_domain,
                analysis.model_version,
                analysis.experiment_id,
                analysis.prediction,
                analysis.risk_score,
                analysis.risk_level,
                user_id or "anonymous",
            )

            # 1. Create Analysis Row including all Phase 3 runtime inference fields
            db_analysis = Analysis(
                id=analysis_uuid,
                user_id=user_uuid,
                request_id=request_uuid,
                input_type=analysis.input_type.value,
                status=analysis.status.value,
                prediction=analysis.prediction,
                risk_level=analysis.risk_level,
                risk_score=analysis.risk_score,
                ml_confidence=analysis.ml_confidence,
                indicator_score=analysis.indicator_score,
                threat_score=analysis.threat_score,
                ocr_confidence=analysis.ocr_confidence,
                summary=analysis.summary,
                is_mock=analysis.is_mock,
                created_at=analysis.created_at,
                updated_at=datetime.now(timezone.utc),
                completed_at=datetime.now(timezone.utc) if analysis.status == AnalysisStatus.COMPLETED else None,
                # Phase 3 fields
                prediction_domain=analysis.prediction_domain,
                model_version=analysis.model_version,
                experiment_id=analysis.experiment_id,
                qr_payload=analysis.qr_payload,
                reasons_json=json.dumps(analysis.reasons) if analysis.reasons else None,
                risk_contributors_json=json.dumps(analysis.risk_contributors) if analysis.risk_contributors else None,
                weights_used_json=json.dumps(analysis.weights_used) if analysis.weights_used else None,
                recommendations_json=json.dumps(analysis.recommendations) if analysis.recommendations else None,
            )
            self.db.add(db_analysis)

            # 2. Create Analysis Input Row (Metadata + content, respecting privacy)
            content_hash = None
            text_content = analysis.extracted_text
            db_sender = sender
            db_subject = subject

            if not settings.PERSIST_RAW_ANALYSIS_TEXT:
                text_content = None
                db_sender = None
                db_subject = None

            mime_type = None
            file_size_bytes = None
            original_filename = None

            if analysis.input_type == InputType.SCREENSHOT:
                mime_type = "image/png"  # Standard fallback
                original_filename = "upload.png"

            db_input = AnalysisInput(
                id=uuid.uuid4(),
                analysis_id=analysis_uuid,
                input_type=analysis.input_type.value,
                text_content=text_content,
                sender=db_sender,
                subject=db_subject,
                original_filename=original_filename,
                mime_type=mime_type,
                file_size_bytes=file_size_bytes,
                content_hash=content_hash,
                created_at=datetime.now(timezone.utc)
            )
            self.db.add(db_input)

            # 3. Create Component Status Rows
            for comp_name, comp_state in analysis.component_statuses.items():
                db_comp = AnalysisComponentStatus(
                    id=uuid.uuid4(),
                    analysis_id=analysis_uuid,
                    component_name=comp_name,
                    status=comp_state.value,
                    error_code=None,
                    error_message=None,
                    started_at=datetime.now(timezone.utc) if comp_state != ComponentStatusState.PENDING else None,
                    completed_at=datetime.now(timezone.utc) if comp_state in (ComponentStatusState.COMPLETED, ComponentStatusState.SKIPPED) else None,
                    updated_at=datetime.now(timezone.utc)
                )
                self.db.add(db_comp)
            # 4. Save Extracted URLs and Threat Intelligence Results
            if analysis.threat_intelligence:
                for u in analysis.threat_intelligence.urls:
                    url_uuid = uuid.uuid4()
                    db_url = ExtractedUrl(
                        id=url_uuid,
                        analysis_id=analysis_uuid,
                        url=u.url,
                        normalized_url=u.url
                    )
                    self.db.add(db_url)
                    
                if analysis.threat_intelligence.providers:
                    for name, prov_detail in analysis.threat_intelligence.providers.items():
                        malicious_cnt = None
                        suspicious_cnt = None
                        age_days = None
                        rep_score = None
                        
                        clean_details = {}
                        if prov_detail.details:
                            clean_details = json.loads(json.dumps(prov_detail.details))
                            malicious_counts = []
                            suspicious_counts = []
                            for target, metrics in clean_details.items():
                                if isinstance(metrics, dict):
                                    metrics.pop("raw_response", None)
                                    if metrics.get("status") == "completed" or metrics.get("status") == "rate_limited":
                                        if "malicious_count" in metrics:
                                            malicious_counts.append(metrics["malicious_count"])
                                        if "suspicious_count" in metrics:
                                            suspicious_counts.append(metrics["suspicious_count"])
                                        if "domain_age_days" in metrics:
                                            age_days = metrics["domain_age_days"]
                                        if "reputation" in metrics:
                                            rep_score = metrics["reputation"]
                            if malicious_counts:
                                malicious_cnt = max(malicious_counts)
                            if suspicious_counts:
                                suspicious_cnt = max(suspicious_counts)
                                
                        db_res = ThreatIntelligenceResult(
                            id=uuid.uuid4(),
                            analysis_id=analysis_uuid,
                            provider=name,
                            status=prov_detail.status.value if hasattr(prov_detail.status, "value") else str(prov_detail.status),
                            malicious_count=malicious_cnt,
                            suspicious_count=suspicious_cnt,
                            domain_age_days=age_days,
                            reputation_score=rep_score,
                            response_metadata=clean_details
                        )
                        self.db.add(db_res)

            # Commit the transaction atomically
            self.db.commit()
            logger.info(
                "[Persistence] Successfully persisted analysis %s (domain=%s, prediction=%s).",
                analysis.analysis_id, analysis.prediction_domain, analysis.prediction,
            )
            
        except SQLAlchemyError as exc:
            self.db.rollback()
            exc_type = type(exc).__name__
            exc_msg = str(exc)
            orig_error = str(getattr(exc, "orig", "N/A"))
            sql_statement = getattr(exc, "statement", "N/A")
            sql_params = str(getattr(exc, "params", "N/A"))
            
            log_msg = (
                f"[Persistence Failure] Repository Method: save | "
                f"Analysis ID: {analysis.analysis_id} | "
                f"Request ID: {analysis.request_id} | "
                f"Exception Type: {exc_type} | "
                f"Exception Message: {exc_msg} | "
                f"Original Driver Error: {orig_error} | "
                f"SQL Statement: {sql_statement} | "
                f"Parameters: {sql_params}"
            )
            logger.exception(log_msg, exc_info=exc)
            
            raise DatabaseOperationFailed(
                message="Failed to write analysis record to SQL database.",
                details={
                    "exception_type": exc_type,
                    "exception_message": exc_msg,
                    "orig_error": orig_error,
                    "sql_statement": sql_statement if settings.DEBUG else None,
                    "sql_params": sql_params if settings.DEBUG else None,
                    "analysis_id": analysis.analysis_id,
                    "request_id": analysis.request_id
                }
            ) from exc

    def get_by_id(self, analysis_id: str) -> Optional[AnalysisResponse]:
        try:
            analysis_uuid = uuid.UUID(analysis_id)
        except ValueError:
            return None

        try:
            # Query analysis along with component statuses and inputs
            db_analysis = self.db.execute(
                select(Analysis).where(Analysis.id == analysis_uuid)
            ).scalar_one_or_none()
        except SQLAlchemyError as exc:
            exc_type = type(exc).__name__
            exc_msg = str(exc)
            orig_error = str(getattr(exc, "orig", "N/A"))
            sql_statement = getattr(exc, "statement", "N/A")
            sql_params = str(getattr(exc, "params", "N/A"))
            
            log_msg = (
                f"[Persistence Failure] Repository Method: get_by_id | "
                f"Analysis ID: {analysis_id} | "
                f"Exception Type: {exc_type} | "
                f"Exception Message: {exc_msg} | "
                f"Original Driver Error: {orig_error} | "
                f"SQL Statement: {sql_statement} | "
                f"Parameters: {sql_params}"
            )
            logger.exception(log_msg, exc_info=exc)
            raise DatabaseOperationFailed(
                message="Failed to retrieve analysis record from SQL database.",
                details={
                    "exception_type": exc_type,
                    "exception_message": exc_msg,
                    "orig_error": orig_error,
                    "analysis_id": analysis_id
                }
            ) from exc

        if not db_analysis:
            return None

        return self._db_to_response(db_analysis)

    def list_all(self, limit: int = 20, offset: int = 0, user_id: Optional[str] = None) -> List[AnalysisResponse]:
        # Enforce safety limits to prevent denial-of-service
        limit = min(max(1, limit), 50)
        offset = max(0, offset)

        try:
            stmt = select(Analysis).order_by(Analysis.created_at.desc())
            if user_id:
                stmt = stmt.where(Analysis.user_id == uuid.UUID(user_id))

            db_analyses = self.db.execute(
                stmt.limit(limit).offset(offset)
            ).scalars().all()

            return [self._db_to_response(db) for db in db_analyses]

        except SQLAlchemyError as exc:
            exc_type = type(exc).__name__
            exc_msg = str(exc)
            orig_error = str(getattr(exc, "orig", "N/A"))
            sql_statement = getattr(exc, "statement", "N/A")
            sql_params = str(getattr(exc, "params", "N/A"))
            
            log_msg = (
                f"[Persistence Failure] Repository Method: list_all | "
                f"Exception Type: {exc_type} | "
                f"Exception Message: {exc_msg} | "
                f"Original Driver Error: {orig_error} | "
                f"SQL Statement: {sql_statement} | "
                f"Parameters: {sql_params}"
            )
            logger.exception(log_msg, exc_info=exc)
            raise DatabaseOperationFailed(
                message="Failed to retrieve history records from SQL database.",
                details={
                    "exception_type": exc_type,
                    "exception_message": exc_msg,
                    "orig_error": orig_error
                }
            ) from exc

    def save_feedback(
        self,
        analysis_id: str,
        helpful: Optional[bool],
        incorrect_prediction: bool,
        expected_label: Optional[str],
        comments: Optional[str],
        user_id: Optional[str] = None
    ) -> None:
        try:
            analysis_uuid = uuid.UUID(analysis_id)
        except ValueError:
            raise ResourceNotFoundException(f"Invalid scan ID '{analysis_id}'.")

        # Validate that the analysis record actually exists
        analysis_exists = self.db.execute(
            select(Analysis.id).where(Analysis.id == analysis_uuid)
        ).scalar_one_or_none()

        if not analysis_exists:
            raise ResourceNotFoundException(f"Scan session '{analysis_id}' was not found.")

        # Persist feedback
        try:
            db_feedback = Feedback(
                id=uuid.uuid4(),
                analysis_id=analysis_uuid,
                user_id=uuid.UUID(user_id) if user_id else None,
                helpful=helpful,
                incorrect_prediction=incorrect_prediction,
                expected_label=expected_label,
                comments=comments,
                created_at=datetime.now(timezone.utc)
            )
            self.db.add(db_feedback)
            self.db.commit()
            logger.info(f"Feedback stored for scan {analysis_id} successfully.")
            
        except SQLAlchemyError as exc:
            self.db.rollback()
            exc_type = type(exc).__name__
            exc_msg = str(exc)
            orig_error = str(getattr(exc, "orig", "N/A"))
            sql_statement = getattr(exc, "statement", "N/A")
            sql_params = str(getattr(exc, "params", "N/A"))
            
            log_msg = (
                f"[Persistence Failure] Repository Method: save_feedback | "
                f"Analysis ID: {analysis_id} | "
                f"Exception Type: {exc_type} | "
                f"Exception Message: {exc_msg} | "
                f"Original Driver Error: {orig_error} | "
                f"SQL Statement: {sql_statement} | "
                f"Parameters: {sql_params}"
            )
            logger.exception(log_msg, exc_info=exc)
            raise DatabaseOperationFailed(
                message="Failed to record user feedback comments to SQL database.",
                details={
                    "exception_type": exc_type,
                    "exception_message": exc_msg,
                    "orig_error": orig_error,
                    "analysis_id": analysis_id
                }
            ) from exc

    def get_dashboard_summary(self, user_id: Optional[str] = None) -> dict:
        try:
            # Query counts dynamically
            total_stmt = select(func.count(Analysis.id))
            high_stmt = select(func.count(Analysis.id)).where(Analysis.risk_level == "high")
            medium_stmt = select(func.count(Analysis.id)).where(Analysis.risk_level == "medium")
            low_stmt = select(func.count(Analysis.id)).where(Analysis.risk_level == "low")
            
            if user_id:
                u_uuid = uuid.UUID(user_id)
                total_stmt = total_stmt.where(Analysis.user_id == u_uuid)
                high_stmt = high_stmt.where(Analysis.user_id == u_uuid)
                medium_stmt = medium_stmt.where(Analysis.user_id == u_uuid)
                low_stmt = low_stmt.where(Analysis.user_id == u_uuid)
                
            total = self.db.execute(total_stmt).scalar() or 0
            high = self.db.execute(high_stmt).scalar() or 0
            medium = self.db.execute(medium_stmt).scalar() or 0
            low = self.db.execute(low_stmt).scalar() or 0
            
            # Fetch last 5 records
            recent = self.list_all(limit=5, offset=0, user_id=user_id)
            
            return {
                "total_analyses": total,
                "high_risk_count": high,
                "medium_risk_count": medium,
                "low_risk_count": low,
                "recent_analyses": recent,
                "daily_tip": {
                    "title": "Verify UPI Payment Requests",
                    "content": "UPI transactions cannot be reversed easily. Never transfer money to a caller claiming you won a sweepstakes or reward. Verify their ID directly in your official banking portal."
                }
            }
        except SQLAlchemyError as exc:
            exc_type = type(exc).__name__
            exc_msg = str(exc)
            orig_error = str(getattr(exc, "orig", "N/A"))
            sql_statement = getattr(exc, "statement", "N/A")
            sql_params = str(getattr(exc, "params", "N/A"))
            
            log_msg = (
                f"[Persistence Failure] Repository Method: get_dashboard_summary | "
                f"Exception Type: {exc_type} | "
                f"Exception Message: {exc_msg} | "
                f"Original Driver Error: {orig_error} | "
                f"SQL Statement: {sql_statement} | "
                f"Parameters: {sql_params}"
            )
            logger.exception(log_msg, exc_info=exc)
            raise DatabaseOperationFailed(
                message="Failed to compute dashboard summary metrics from SQL tables.",
                details={
                    "exception_type": exc_type,
                    "exception_message": exc_msg,
                    "orig_error": orig_error
                }
            ) from exc


class SQLAlchemyUserRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_by_email(self, email: str) -> Optional[User]:
        normalized_email = email.strip().lower()
        return self.db.execute(select(User).where(User.email == normalized_email)).scalar_one_or_none()

    def get_by_id(self, user_id: uuid.UUID) -> Optional[User]:
        return self.db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()

    def create(self, email: str, password_hash: str, full_name: Optional[str] = None) -> User:
        try:
            normalized_email = email.strip().lower()
            user = User(
                id=uuid.uuid4(),
                email=normalized_email,
                password_hash=password_hash,
                full_name=full_name,
                role="user",
                is_active=True,
                is_verified=False
            )
            self.db.add(user)
            self.db.commit()
            self.db.refresh(user)
            return user
        except SQLAlchemyError as e:
            self.db.rollback()
            logger.error(f"Failed to create user account: {str(e)}")
            raise AppException(
                code=ErrorCode.DATABASE_OPERATION_FAILED,
                message="Failed to write user registry to database.",
                status_code=500
            )

    def update(self, user: User) -> User:
        try:
            user.updated_at = datetime.now(timezone.utc)
            self.db.add(user)
            self.db.commit()
            self.db.refresh(user)
            return user
        except SQLAlchemyError as e:
            self.db.rollback()
            logger.error(f"Failed to update user account: {str(e)}")
            raise AppException(
                code=ErrorCode.DATABASE_OPERATION_FAILED,
                message="Failed to update user registry details.",
                status_code=500
            )


class SQLAlchemySessionRepository:
    def __init__(self, db: Session):
        self.db = db

    def create_session(
        self,
        user_id: uuid.UUID,
        token_hash: str,
        expires_at: datetime,
        ip_hash: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> UserSession:
        try:
            session = UserSession(
                id=uuid.uuid4(),
                user_id=user_id,
                token_hash=token_hash,
                expires_at=expires_at,
                ip_hash=ip_hash,
                user_agent=user_agent
            )
            self.db.add(session)
            self.db.commit()
            self.db.refresh(session)
            return session
        except SQLAlchemyError as e:
            self.db.rollback()
            logger.error(f"Failed to write session token hash: {str(e)}")
            raise AppException(
                code=ErrorCode.DATABASE_OPERATION_FAILED,
                message="Failed to write session token hash to database.",
                status_code=500
            )

    def get_active_session_by_hash(self, token_hash: str) -> Optional[UserSession]:
        current_time = datetime.now(timezone.utc)
        return self.db.execute(
            select(UserSession).where(
                UserSession.token_hash == token_hash,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > current_time
            )
        ).scalar_one_or_none()

    def update_session(self, session: UserSession) -> UserSession:
        try:
            self.db.add(session)
            self.db.commit()
            self.db.refresh(session)
            return session
        except SQLAlchemyError as e:
            self.db.rollback()
            logger.error(f"Failed to update session status: {str(e)}")
            raise AppException(
                code=ErrorCode.DATABASE_OPERATION_FAILED,
                message="Failed to update session details.",
                status_code=500
            )

    def revoke_session(self, token_hash: str) -> None:
        try:
            session = self.db.execute(
                select(UserSession).where(UserSession.token_hash == token_hash)
            ).scalar_one_or_none()
            if session:
                session.revoked_at = datetime.now(timezone.utc)
                self.db.add(session)
                self.db.commit()
        except SQLAlchemyError as e:
            self.db.rollback()
            logger.error(f"Failed to revoke session: {str(e)}")

    def revoke_all_user_sessions(self, user_id: uuid.UUID) -> None:
        try:
            sessions = self.db.execute(
                select(UserSession).where(
                    UserSession.user_id == user_id,
                    UserSession.revoked_at.is_(None)
                )
            ).scalars().all()
            for s in sessions:
                s.revoked_at = datetime.now(timezone.utc)
                self.db.add(s)
            self.db.commit()
        except SQLAlchemyError as e:
            self.db.rollback()
            logger.error(f"Failed to revoke all user sessions: {str(e)}")
