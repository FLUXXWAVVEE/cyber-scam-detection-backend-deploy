from typing import Dict, Any, Optional

def extract_metadata_features(
    channel: str,
    sender: Optional[str] = None,
    subject: Optional[str] = None
) -> Dict[str, Any]:
    """Extracts features from transaction delivery contexts."""
    sender_len = len(sender) if sender else 0
    subject_len = len(subject) if subject else 0
    
    return {
        "channel_type": channel.lower(),
        "sender_length": sender_len,
        "subject_length": subject_len,
        "has_sender": sender_len > 0,
        "has_subject": subject_len > 0
    }
