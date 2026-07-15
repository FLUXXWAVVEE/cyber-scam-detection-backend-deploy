import logging
import httpx
from app.core.config import settings

logger = logging.getLogger("app.services.ai.url_analysis.resolver")

# Configurable list of typical link shorteners
SUSPICIOUS_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rebrand.ly", "is.gd", "buff.ly", "tiny.cc", "adf.ly"
]

def is_shortener(domain: str) -> bool:
    """Returns True if the domain corresponds to a known link shortener."""
    return domain.lower() in SUSPICIOUS_SHORTENERS

async def resolve_redirect(url: str, timeout_secs: float = 2.0) -> str:
    """Follows HTTP redirects to resolve shortened URL links.
    
    If redirection fails or times out, returns the original URL.
    """
    if not url:
        return ""
        
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=timeout_secs) as client:
            response = await client.head(url)
            resolved = str(response.url)
            logger.info(f"Resolved {url} to {resolved}")
            return resolved
    except Exception as e:
        logger.warning(f"Failed to resolve redirects for {url}: {str(e)}")
        return url
