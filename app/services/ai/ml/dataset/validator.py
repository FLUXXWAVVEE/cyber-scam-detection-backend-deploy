import os
import json
import logging
from datetime import datetime, timezone
from typing import List, Dict, Any, Tuple

logger = logging.getLogger("app.services.ai.ml.dataset.validator")

class DatasetValidator:
    """Validates structural schemas, detects duplicates, encoding/value anomalies, and saves validation reports."""
    
    def validate_records(
        self,
        records: List[Dict[str, Any]],
        dataset_name: str,
        reports_dir: str = "datasets/reports"
    ) -> Tuple[bool, Dict[str, Any]]:
        """Performs comprehensive checks on raw loaded records.
        
        Returns:
            Tuple[is_valid, validation_report_dict]
        """
        os.makedirs(reports_dir, exist_ok=True)
        
        total_rows = len(records)
        missing_text = 0
        missing_label = 0
        type_mismatches = 0
        duplicate_count = 0
        empty_count = 0
        invalid_label_count = 0
        
        seen_texts = set()
        errors = []
        
        if total_rows == 0:
            errors.append("Dataset has 0 rows.")
            report = {
                "dataset_name": dataset_name,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "total_rows": 0,
                "is_valid": False,
                "errors": errors
            }
            self._save_report(report, dataset_name, reports_dir)
            return False, report
            
        for idx, row in enumerate(records):
            text = row.get("raw_text") if row.get("raw_text") is not None else row.get("text")
            label = row.get("raw_label") if row.get("raw_label") is not None else row.get("label")
            
            # 1. Missing values & Empty records
            if text is None:
                missing_text += 1
            elif not str(text).strip():
                empty_count += 1
                
            if label is None:
                missing_label += 1
                
            # 2. Type Mismatch Checks
            if text is not None and not isinstance(text, (str, int, float)):
                type_mismatches += 1
                errors.append(f"Row {idx}: Invalid text type '{type(text).__name__}'")
                
            # 3. Check for duplicates
            if text is not None:
                text_str = str(text).strip()
                if text_str in seen_texts:
                    duplicate_count += 1
                seen_texts.add(text_str)
                
            # 4. Check for invalid label strings
            if label is not None:
                label_str = str(label).strip().lower()
                # If it cannot be recognized by label mapper standard keywords
                if label_str not in ("scam", "spam", "phish", "phishing", "fraud", "safe", "legitimate", "ham", "normal", "1", "0"):
                    invalid_label_count += 1
                    
        is_valid = len(errors) == 0 and missing_text == 0 and missing_label == 0
        
        report = {
            "dataset_name": dataset_name,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "total_rows": total_rows,
            "is_valid": is_valid,
            "missing_text_count": missing_text,
            "missing_label_count": missing_label,
            "empty_text_count": empty_count,
            "type_mismatches_count": type_mismatches,
            "duplicate_count": duplicate_count,
            "invalid_label_count": invalid_label_count,
            "duplicate_ratio": round(duplicate_count / total_rows, 4) if total_rows > 0 else 0,
            "errors": errors
        }
        
        self._save_report(report, dataset_name, reports_dir)
        return is_valid, report

    def _save_report(self, report: dict, dataset_name: str, reports_dir: str):
        clean_name = dataset_name.replace("/", "_").replace("\\", "_")
        report_path = os.path.join(reports_dir, f"validation_{clean_name}_report.json")
        try:
            with open(report_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
            logger.info(f"Saved validation report for '{dataset_name}' to {report_path}")
        except Exception as e:
            logger.error(f"Failed to save validation report: {str(e)}")

def validate_dataset(records: List[Dict[str, Any]]) -> Tuple[bool, List[str]]:
    """Legacy validation function wrapper for backward compatibility."""
    validator = DatasetValidator()
    is_valid, report = validator.validate_records(records, "legacy_dataset")
    return is_valid, report.get("errors", [])
