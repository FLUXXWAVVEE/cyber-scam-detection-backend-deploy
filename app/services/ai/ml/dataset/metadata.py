from datetime import datetime, timezone
from typing import List, Dict, Any

def generate_dataset_metadata(
    records: List[Dict[str, Any]],
    version: str = "1.0.0"
) -> Dict[str, Any]:
    """Computes distribution stats and summary metrics for a dataset."""
    total = len(records)
    if total == 0:
        return {
            "version": version,
            "total_records": 0,
            "class_distribution": {},
            "channel_distribution": {},
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
    class_counts = {}
    channel_counts = {}
    
    for r in records:
        lbl = r.get("label", "unknown")
        chan = r.get("channel", "unknown")
        
        class_counts[lbl] = class_counts.get(lbl, 0) + 1
        channel_counts[chan] = channel_counts.get(chan, 0) + 1
        
    # Calculate ratios
    class_dist = {k: {"count": v, "ratio": v / total} for k, v in class_counts.items()}
    channel_dist = {k: {"count": v, "ratio": v / total} for k, v in channel_counts.items()}
    
    return {
        "version": version,
        "total_records": total,
        "class_distribution": class_dist,
        "channel_distribution": channel_dist,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
