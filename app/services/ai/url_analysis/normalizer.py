from urllib.parse import urlparse, urlunparse

def normalize_url(url: str) -> str:
    """Normalizes protocol formats, strips trailing slashes, and lowercases domains."""
    if not url:
        return ""
    
    # Prepend http if protocol is missing
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
        
    try:
        parsed = urlparse(url)
        # Lowercase scheme and netloc (domain + port)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()
        path = parsed.path
        
        # Remove trailing slash from root path
        if path == "/":
            path = ""
            
        normalized = urlunparse((
            scheme,
            netloc,
            path,
            parsed.params,
            parsed.query,
            parsed.fragment
        ))
        return normalized
    except Exception:
        return url.strip().lower()
