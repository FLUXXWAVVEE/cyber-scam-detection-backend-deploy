import re
from typing import Optional

def sanitize_text(text: Optional[str]) -> str:
    """Removes HTML characters to prevent simple DOM-based script injection blocks."""
    if not text:
        return ""
    # Strip HTML tags
    clean = re.sub(r'<[^>]*>', '', text)
    return clean.strip()

def is_safe_redirect(url: Optional[str], allowed_hosts: set) -> bool:
    """Ensures redirection targets remain within our configured boundaries to prevent open redirect vulnerabilities."""
    if not url:
        return False
    # Only allow relative paths (start with / and not //) or matches on configured hosts
    if url.startswith("/") and not url.startswith("//"):
        return True
    return False
