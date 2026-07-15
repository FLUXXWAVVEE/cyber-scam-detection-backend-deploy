import re
from typing import List

# Simple robust URL regex pattern
URL_PATTERN = re.compile(
    r"https?://(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_\+.~#?&//=]*)"
)

def extract_urls(text: str) -> List[str]:
    """Scans raw text and returns a list of matched URL strings."""
    if not text:
        return []
    return list(set(URL_PATTERN.findall(text)))
