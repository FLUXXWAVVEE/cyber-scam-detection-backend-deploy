import re
import unicodedata

def clean_whitespace(text: str) -> str:
    """Collapses multiple spaces, tabs, and newlines into single spaces."""
    if not text:
        return ""
    return re.sub(r"\s+", " ", text).strip()

def normalize_unicode(text: str) -> str:
    """Normalizes characters into NFKD format."""
    if not text:
        return ""
    return unicodedata.normalize("NFKD", text)

def strip_emojis(text: str) -> str:
    """Removes or replaces emoji sequences to normalize plain-text tokens."""
    if not text:
        return ""
    # Unicode range for typical emojis and pictographs
    emoji_pattern = re.compile(
        "["
        "\U00010000-\U0010ffff"  # Supplemental planes (emojis)
        "\u2600-\u27bf"          # Miscellaneous symbols / dingbats
        "\u200d"                 # Zero Width Joiner
        "]+",
        flags=re.UNICODE
    )
    return emoji_pattern.sub("", text)

def clean_text(text: str) -> str:
    """Fully cleans and normalizes raw text for feature extraction."""
    text = normalize_unicode(text)
    text = clean_whitespace(text)
    return text.lower()
