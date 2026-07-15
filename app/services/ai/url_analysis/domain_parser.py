from urllib.parse import urlparse

def parse_domain(url: str) -> str:
    """Extracts the lowercased host/domain name (e.g. 'sub.google.com') from a URL."""
    if not url:
        return ""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    try:
        parsed = urlparse(url)
        netloc = parsed.netloc.split(":")[0]  # Strip port number
        return netloc.lower()
    except Exception:
        return ""

def get_tld(domain: str) -> str:
    """Returns the top level domain suffix (e.g. 'com', 'org', 'co.in')."""
    if not domain:
        return ""
    parts = domain.split(".")
    if len(parts) > 1:
        # Check for multi-part TLD suffixes like .co.in
        if parts[-2] in ("co", "gov", "ac", "org", "net"):
            return ".".join(parts[-2:])
        return parts[-1]
    return ""
