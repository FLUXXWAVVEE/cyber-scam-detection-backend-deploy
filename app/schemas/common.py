from enum import Enum

class InputType(str, Enum):
    SCREENSHOT = "screenshot"
    SMS = "sms"
    EMAIL = "email"
    WHATSAPP = "whatsapp"
    URL = "url"
    QR = "qr"

class AnalysisStatus(str, Enum):
    RECEIVED = "received"
    VALIDATING = "validating"
    PROCESSING = "processing"
    COMPLETED = "completed"
    PARTIAL_SUCCESS = "partial_success"
    NOT_IMPLEMENTED = "not_implemented"
    FAILED = "failed"

class ComponentStatusState(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"
    TIMEOUT = "timeout"
    FAILED = "failed"
    RATE_LIMITED = "rate_limited"
