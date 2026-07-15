import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from app.core.config import settings

class StructuredJSONFormatter(logging.Formatter):
    """Formats log records into a structured JSON string, filtering out sensitive properties."""
    
    # Sensitive keys that must be redacted from logs
    SENSITIVE_KEYS = {
        "password", "password_confirm", "confirm_password", "token", "auth_token", 
        "authorization", "content", "body", "sms_content", "whatsapp_chat", 
        "screenshot", "file", "email_body", "upi_id", "otp", "card"
    }

    def format(self, record: logging.LogRecord) -> str:
        log_data: Dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "message": record.getMessage(),
            "logger": record.name,
        }

        # Inject context attributes if available, falling back to ContextVar
        from app.middleware.request_id import request_id_var
        request_id = getattr(record, "request_id", None) or request_id_var.get()
        if request_id:
            log_data["request_id"] = request_id

        # Merge additional custom key-values from record attributes
        if hasattr(record, "extra_info") and isinstance(record.extra_info, dict):
            redacted_extra = self._redact_dict(record.extra_info)
            log_data.update(redacted_extra)

        # Include exception traces only in non-production environments
        if record.exc_info:
            if not settings.is_production:
                log_data["exception"] = self.formatException(record.exc_info)
            else:
                log_data["exception"] = "Redacted in production paths."

        return json.dumps(log_data)

    def _redact_dict(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Recursively search and redact keys holding potentially sensitive PII parameters."""
        redacted = {}
        for k, v in data.items():
            if k.lower() in self.SENSITIVE_KEYS:
                redacted[k] = "[REDACTED]"
            elif isinstance(v, dict):
                redacted[k] = self._redact_dict(v)
            elif isinstance(v, list):
                redacted[k] = [self._redact_dict(item) if isinstance(item, dict) else item for item in v]
            else:
                redacted[k] = v
        return redacted

def setup_logging() -> None:
    """Configures structured JSON logging output stream."""
    logger = logging.getLogger()
    logger.setLevel(settings.LOG_LEVEL)

    # Clear existing handlers to prevent duplicate outputs
    logger.handlers = []

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(StructuredJSONFormatter())
    logger.addHandler(handler)

# Export standard Logger getter
def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
