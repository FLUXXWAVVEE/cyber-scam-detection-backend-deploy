import json
import logging
from typing import List, Dict, Any, Optional
from app.services.ai.ml.dataset.validator import validate_dataset

logger = logging.getLogger("app.services.ai.ml.dataset.loader")

class DatasetLoader:
    """Handles parsing and structural loading of scam detection datasets."""
    
    def load_from_json_string(self, raw_data: str) -> List[Dict[str, Any]]:
        """Parses a raw JSON list string into records."""
        try:
            records = json.loads(raw_data)
            if not isinstance(records, list):
                raise ValueError("JSON root must be a list of records.")
            return records
        except Exception as e:
            logger.error(f"Failed to parse dataset JSON: {str(e)}")
            raise ValueError(f"Dataset parse error: {str(e)}")

    def load_from_csv_string(self, raw_data: str) -> List[Dict[str, Any]]:
        """Splits a basic CSV string into dictionaries (fallback wrapper)."""
        records = []
        lines = raw_data.strip().split("\n")
        if not lines:
            return []
            
        headers = [h.strip().replace('"', '') for h in lines[0].split(",")]
        
        for idx, line in enumerate(lines[1:]):
            if not line.strip():
                continue
            parts = [p.strip().replace('"', '') for p in line.split(",")]
            if len(parts) != len(headers):
                logger.warning(f"Row {idx}: Col count mismatch. Skipping.")
                continue
            records.append(dict(zip(headers, parts)))
            
        return records
