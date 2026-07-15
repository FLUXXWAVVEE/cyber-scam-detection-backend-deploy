import os
import json
import logging
from typing import List, Dict, Any
from app.services.ai.nlp.cleaner import clean_text
from app.services.ai.ml.dataset.label_mapper import LabelMapper

logger = logging.getLogger("app.services.ai.ml.dataset.cleaner")

class DatasetCleaner:
    """Standardizes dataset rows, normalizing whitespace, unicodes, and mapping labels."""
    
    def __init__(self):
        self.label_mapper = LabelMapper()
        
    def clean_records(
        self,
        records: List[Dict[str, Any]],
        dataset_name: str,
        processed_dir: str = "datasets/processed"
    ) -> List[Dict[str, Any]]:
        """Applies normalizations, filters nulls, drops duplicates, and saves output to processed/."""
        os.makedirs(processed_dir, exist_ok=True)
        
        cleaned_list = []
        seen_texts = set()
        
        for idx, row in enumerate(records):
            raw_text = row.get("raw_text")
            raw_label = row.get("raw_label")
            orig_row = row.get("original_row_number") or (idx + 1)
            raw_dict = row.get("complete_original_row") or {}
            
            # Skip rows missing vital fields (null handling)
            if raw_text is None or raw_label is None:
                continue
                
            # Whitespace and Unicode normalization
            cleaned_txt = clean_text(str(raw_text))
            if not cleaned_txt.strip():
                continue
                
            # Label normalization
            mapped_lbl = self.label_mapper.map_label(raw_label)
            
            # Duplicate removal (only discard duplicate texts if they have the same label)
            seen_key = (cleaned_txt, mapped_lbl)
            if seen_key in seen_texts:
                continue
            seen_texts.add(seen_key)
            
            cleaned_list.append({
                "text": cleaned_txt,
                "label": mapped_lbl,
                "original_row_number": orig_row,
                "complete_original_row": raw_dict
            })
            
        # Write to processed/ directory
        clean_name = dataset_name.replace("/", "_").replace("\\", "_")
        output_path = os.path.join(processed_dir, f"{clean_name}_cleaned.json")
        try:
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(cleaned_list, f, indent=2)
            logger.info(f"Saved cleaned dataset to {output_path}. Rows: {len(cleaned_list)}")
        except Exception as e:
            logger.error(f"Failed to save cleaned dataset: {str(e)}")
            
        return cleaned_list
