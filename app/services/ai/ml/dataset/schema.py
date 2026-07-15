from typing import List, Dict, Any

CANONICAL_COLUMNS = {
    "text": str,
    "channel": str,
    "label": str  # 'scam' or 'safe'
}

def get_required_fields() -> List[str]:
    """Returns the names of all mandatory dataset columns."""
    return list(CANONICAL_COLUMNS.keys())
