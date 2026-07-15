import os
import json
import hashlib
import logging
from datetime import datetime, timezone
from typing import List, Dict, Any

logger = logging.getLogger("app.services.ai.ml.dataset.fingerprint")

def calculate_sha256(file_path: str) -> str:
    """Computes SHA256 hash of a file's raw content bytes."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

class DatasetFingerprinter:
    """Generates unique statistical and cryptographic fingerprints for data files."""
    
    def generate_fingerprint(
        self,
        file_path: str,
        records: List[Dict[str, Any]],
        dataset_name: str,
        version: str = "1.0.0",
        reports_dir: str = "datasets/reports"
    ) -> Dict[str, Any]:
        """Generates statistical hash and metrics summary fingerprint, saving to reports/."""
        os.makedirs(reports_dir, exist_ok=True)
        
        file_hash = calculate_sha256(file_path) if os.path.exists(file_path) else "in-memory"
        total_rows = len(records)
        
        # Calculate stats
        seen_texts = set()
        duplicate_count = 0
        missing_count = 0
        class_distribution = {}
        
        for r in records:
            txt = r.get("text") or r.get("raw_text")
            lbl = r.get("label") or r.get("raw_label", "unknown")
            
            if txt is None:
                missing_count += 1
            else:
                txt_str = str(txt).strip()
                if txt_str in seen_texts:
                    duplicate_count += 1
                seen_texts.add(txt_str)
                
            class_distribution[lbl] = class_distribution.get(lbl, 0) + 1
            
        duplicate_ratio = round(duplicate_count / total_rows, 4) if total_rows > 0 else 0.0
        missing_ratio = round(missing_count / total_rows, 4) if total_rows > 0 else 0.0
        
        fingerprint = {
            "dataset_name": dataset_name,
            "dataset_version": version,
            "sha256_hash": file_hash,
            "rows_count": total_rows,
            "columns_count": len(records[0].keys()) if total_rows > 0 else 0,
            "duplicate_percentage": duplicate_ratio * 100,
            "missing_percentage": missing_ratio * 100,
            "class_distribution": class_distribution,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        # Save fingerprint to reports
        clean_name = dataset_name.replace("/", "_").replace("\\", "_")
        report_path = os.path.join(reports_dir, f"fingerprint_{clean_name}.json")
        try:
            with open(report_path, "w", encoding="utf-8") as f:
                json.dump(fingerprint, f, indent=2)
            logger.info(f"Saved dataset fingerprint to {report_path}")
        except Exception as e:
            logger.error(f"Failed to save dataset fingerprint: {str(e)}")
            
        return fingerprint
