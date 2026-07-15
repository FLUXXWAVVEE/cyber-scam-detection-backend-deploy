import logging
import hashlib
import json
import os
from typing import List, Dict, Any, Tuple, Optional
from app.services.ai.nlp.cleaner import clean_text

logger = logging.getLogger("app.services.ai.ml.dataset.leakage")

class DataLeakageDetector:
    """Verifies that no text record overlaps exist between Train, Validation, and Test splits."""
    
    def prevent_leakage_and_deduplicate(
        self,
        records: List[Dict[str, Any]],
        reports_dir: str = "datasets/reports",
        min_char_length: int = 30,
        min_word_count: int = 5,
        block_level: str = "HIGH"
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """Normalizes text, detects exact or semantic duplicates using a two-stage candidate generation 
        and confidence evaluation engine, and executes conservative deduplication or blocking decisions.
        """
        os.makedirs(reports_dir, exist_ok=True)
        
        # Mapping level values
        levels_map = {
            "VERY_LOW": 1,
            "LOW": 2,
            "MEDIUM": 3,
            "HIGH": 4,
            "VERY_HIGH": 5
        }
        block_val = levels_map.get(block_level, 4)
        
        # Ensure all records have record_id and dataset_source
        for idx, r in enumerate(records):
            if "dataset_source" not in r:
                r["dataset_source"] = r.get("channel") or "unknown_source"
            if "record_id" not in r:
                r["record_id"] = f"{r['dataset_source']}_{idx}"
                
        # Stage 1: Candidate Generation
        # Build index maps to find potential duplicate candidates
        canonical_map = {}
        body_map = {}
        text_map = {}
        
        def get_metadata_field(row: Dict[str, Any], possible_names: List[str]) -> Optional[str]:
            raw_row = row.get("complete_original_row") or {}
            for k, v in raw_row.items():
                if k.lower().strip() in possible_names:
                    if v is not None:
                        return str(v).strip().lower()
            return None
            
        def clean(t: Optional[str]) -> str:
            if not t:
                return ""
            return clean_text(str(t).lower().strip())
            
        id_to_record = {r["record_id"]: r for r in records}
        candidate_pairs = set()
        
        for r in records:
            body = clean(r.get("text") or r.get("raw_text"))
            subj = get_metadata_field(r, ["subject", "title", "email_subject", "subj"])
            
            # Priority 1: Normalized canonical text (Subject + Body when both exist)
            if subj and body:
                canon = clean(f"{subj}\n{body}")
                if canon not in canonical_map:
                    canonical_map[canon] = []
                canonical_map[canon].append(r)
                
            # Priority 2: Normalized Body (if Subject is unavailable)
            if body:
                if body not in body_map:
                    body_map[body] = []
                body_map[body].append(r)
                
            # Priority 3: Generic Text
            generic_text = clean(r.get("text"))
            if generic_text:
                if generic_text not in text_map:
                    text_map[generic_text] = []
                text_map[generic_text].append(r)
                
        # Generate candidate pairs from canonical maps (Priority 1)
        for canon, r_list in canonical_map.items():
            if len(r_list) > 1:
                for i in range(len(r_list)):
                    for j in range(i + 1, len(r_list)):
                        id1, id2 = r_list[i]["record_id"], r_list[j]["record_id"]
                        candidate_pairs.add((min(id1, id2), max(id1, id2)))
                        
        # Generate candidate pairs from body maps (Priority 2)
        for body, r_list in body_map.items():
            if len(r_list) > 1:
                for i in range(len(r_list)):
                    for j in range(i + 1, len(r_list)):
                        id1, id2 = r_list[i]["record_id"], r_list[j]["record_id"]
                        candidate_pairs.add((min(id1, id2), max(id1, id2)))
                        
        # Generate candidate pairs from text maps (Priority 3)
        for gtxt, r_list in text_map.items():
            if len(r_list) > 1:
                for i in range(len(r_list)):
                    for j in range(i + 1, len(r_list)):
                        id1, id2 = r_list[i]["record_id"], r_list[j]["record_id"]
                        candidate_pairs.add((min(id1, id2), max(id1, id2)))
                        
        # Stage 2: Confidence Evaluation & Conservative Decision Engine
        # Build adjacency graph for HIGH and VERY_HIGH duplicates
        adj = {r["record_id"]: set() for r in records}
        medium_conflicts = []
        
        for id1, id2 in candidate_pairs:
            r1, r2 = id_to_record[id1], id_to_record[id2]
            conf = self._evaluate_duplicate_confidence(r1, r2, min_char_length, min_word_count)
            conf_val = levels_map.get(conf, 0)
            
            # Log diagnostics for low/very_low/medium duplicate candidates
            if conf in ("VERY_LOW", "LOW"):
                logger.debug(f"Diagnostic (LOW/VERY_LOW duplicate candidate): Pair {id1} and {id2} has confidence {conf}.")
            elif conf == "MEDIUM":
                logger.info(f"Diagnostic (MEDIUM duplicate candidate): Pair {id1} and {id2} has confidence {conf}.")
                l1, l2 = r1.get("label"), r2.get("label")
                s1, s2 = r1.get("split") or r1.get("partition"), r2.get("split") or r2.get("partition")
                if (l1 is not None and l2 is not None and l1 != l2) or (s1 and s2 and s1 != s2):
                    medium_conflicts.append({
                        "confidence_class": "MEDIUM",
                        "records": [
                            {
                                "record_id": r1["record_id"],
                                "original_dataset_file": r1.get("original_dataset_file", "unknown"),
                                "original_dataset_folder": r1.get("original_dataset_folder", "unknown"),
                                "original_row_number": r1.get("original_row_number", -1),
                                "label": l1,
                                "partition": s1 or "unassigned",
                                "complete_original_row": r1.get("complete_original_row", {})
                            },
                            {
                                "record_id": r2["record_id"],
                                "original_dataset_file": r2.get("original_dataset_file", "unknown"),
                                "original_dataset_folder": r2.get("original_dataset_folder", "unknown"),
                                "original_row_number": r2.get("original_row_number", -1),
                                "label": l2,
                                "partition": s2 or "unassigned",
                                "complete_original_row": r2.get("complete_original_row", {})
                            }
                        ]
                    })
                    
            if conf_val >= block_val:
                # Add link for DSU connected components grouping
                adj[id1].add(id2)
                adj[id2].add(id1)
                
        # Find connected components for high-confidence grouping
        visited = set()
        final_records = []
        removed_removals = []
        conflicts = []
        
        for r in records:
            rid = r["record_id"]
            if rid not in visited:
                comp = []
                queue = [rid]
                visited.add(rid)
                while queue:
                    curr = queue.pop(0)
                    comp.append(id_to_record[curr])
                    for neighbor in adj[curr]:
                        if neighbor not in visited:
                            visited.add(neighbor)
                            queue.append(neighbor)
                            
                # Component is complete
                if len(comp) == 1:
                    final_records.append(comp[0])
                else:
                    # Check for split or label conflicts in high-confidence component
                    unique_labels = {item.get("label") for item in comp if item.get("label") is not None}
                    unique_splits = {item.get("split") or item.get("partition") for item in comp if item.get("split") or item.get("partition")}
                    
                    rep = comp[0]
                    body_val = rep.get("text") or rep.get("raw_text") or ""
                    canon_body = clean_text(str(body_val))
                    fingerprint = hashlib.sha256(canon_body.encode("utf-8")).hexdigest()
                    
                    if len(unique_labels) > 1 or len(unique_splits) > 1:
                        conflict_entry = {
                            "canonical_hash": fingerprint,
                            "full_selected_text": body_val,
                            "records": [
                                {
                                    "record_id": item["record_id"],
                                    "original_dataset_file": item.get("original_dataset_file", "unknown"),
                                    "original_dataset_folder": item.get("original_dataset_folder", "unknown"),
                                    "selected_text_column": item.get("selected_text_column", "unknown"),
                                    "original_row_number": item.get("original_row_number", -1),
                                    "label": item.get("label"),
                                    "partition": item.get("split") or item.get("partition") or "unassigned",
                                    "complete_original_row": item.get("complete_original_row", {})
                                } for item in comp
                            ]
                        }
                        conflicts.append(conflict_entry)
                    else:
                        # Deduplicate: Keep first copy, drop the rest
                        final_records.append(rep)
                        removed_removals.append({
                            "canonical_record_id": rep.get("record_id"),
                            "text_hash": fingerprint,
                            "label": rep.get("label"),
                            "removed_copies": [
                                {
                                    "record_id": item["record_id"],
                                    "dataset_source": item.get("dataset_source")
                                } for item in comp[1:]
                            ]
                        })
                        
        # Write detailed leakage report if conflicts exist or manual inspection candidates exist
        if conflicts or medium_conflicts:
            leakage_report_path = os.path.join(reports_dir, "detailed_leakage_report.json")
            leakage_report = {
                "status": "unresolved_leakage_conflicts" if conflicts else "no_blocking_conflicts",
                "conflict_count": len(conflicts),
                "unresolved_duplicates": conflicts,
                "manual_inspection_candidates": medium_conflicts
            }
            try:
                with open(leakage_report_path, "w", encoding="utf-8") as f:
                    json.dump(leakage_report, f, indent=2)
                logger.error(f"Saved detailed leakage report to {leakage_report_path}")
            except Exception as e:
                logger.error(f"Failed to save leakage report: {str(e)}")
                
        # Raise blocking error only if high-confidence conflicts exist
        if conflicts:
            error_msg = f"Data Leakage Verification Failed: {len(conflicts)} rows overlap with conflicting labels or pre-assigned splits. See report at: {leakage_report_path}"
            logger.error(error_msg)
            raise ValueError(error_msg)
            
        # Log deduplication report if duplicates were removed
        dedup_report = {
            "status": "deduplication_completed",
            "records_before": len(records),
            "records_after": len(final_records),
            "duplicates_removed": len(records) - len(final_records),
            "removals": removed_removals
        }
        
        dedup_report_path = os.path.join(reports_dir, "validation_deduplication_report.json")
        try:
            with open(dedup_report_path, "w", encoding="utf-8") as f:
                json.dump(dedup_report, f, indent=2)
            logger.info(f"Saved validation deduplication report to {dedup_report_path}")
        except Exception as e:
            logger.error(f"Failed to save deduplication report: {str(e)}")
            
        return final_records, dedup_report

    def _evaluate_duplicate_confidence(
        self,
        r1: Dict[str, Any],
        r2: Dict[str, Any],
        min_char_length: int,
        min_word_count: int
    ) -> str:
        """Evaluates duplicate confidence classes (VERY_HIGH, HIGH, MEDIUM, LOW, VERY_LOW)."""
        # Extract fields
        def get_metadata_field(row: Dict[str, Any], possible_names: List[str]) -> Optional[str]:
            raw_row = row.get("complete_original_row") or {}
            for k, v in raw_row.items():
                if k.lower().strip() in possible_names:
                    if v is not None:
                        return str(v).strip().lower()
            return None

        # Normalize body text
        body1 = clean_text(str(r1.get("text") or r1.get("raw_text") or ""))
        body2 = clean_text(str(r2.get("text") or r2.get("raw_text") or ""))
        
        subj1 = get_metadata_field(r1, ["subject", "title", "email_subject", "subj"])
        subj2 = get_metadata_field(r2, ["subject", "title", "email_subject", "subj"])
        
        send1 = get_metadata_field(r1, ["sender", "from", "email_from", "sender_id"])
        send2 = get_metadata_field(r2, ["sender", "from", "email_from", "sender_id"])
        
        # 1. VERY_HIGH: Same Subject + Same Body
        if subj1 and subj2 and subj1 == subj2 and body1 == body2:
            return "VERY_HIGH"
            
        # 2. LOW: Same Subject + Different Body
        if subj1 and subj2 and subj1 == subj2 and body1 != body2:
            return "LOW"
            
        # 3. MEDIUM: Same Body + Different Subject (or one has subject, other doesn't)
        if body1 == body2:
            if (subj1 and subj2 and subj1 != subj2) or (subj1 and not subj2) or (subj2 and not subj1):
                return "MEDIUM"
                
            # 4. HIGH: Same Body + Different Sender (no subjects or same/empty subjects)
            if send1 and send2 and send1 != send2:
                return "HIGH"
                
            # 5. VERY_LOW: Short text safeguard
            words = body1.split()
            if len(body1) < min_char_length or len(words) < min_word_count:
                return "VERY_LOW"
                
            # Otherwise, long body identical without subject
            return "HIGH"
            
        return "NOT_DUPLICATE"

    def detect_leakage(
        self,
        train_records: List[Dict[str, Any]],
        val_records: List[Dict[str, Any]],
        test_records: List[Dict[str, Any]]
    ) -> bool:
        """Inspects splits for identical text patterns.
        
        Raises ValueError if overlaps exist (data leakage), otherwise returns False.
        """
        train_texts = {r.get("text", "").strip().lower() for r in train_records if r.get("text")}
        val_texts = {r.get("text", "").strip().lower() for r in val_records if r.get("text")}
        test_texts = {r.get("text", "").strip().lower() for r in test_records if r.get("text")}
        
        # Intersection checks
        train_val_overlap = train_texts.intersection(val_texts)
        train_test_overlap = train_texts.intersection(test_texts)
        val_test_overlap = val_texts.intersection(test_texts)
        
        has_leakage = False
        leakage_details = []
        
        if train_val_overlap:
            has_leakage = True
            leakage_details.append(f"{len(train_val_overlap)} rows overlap between Train and Validation sets.")
            
        if train_test_overlap:
            has_leakage = True
            leakage_details.append(f"{len(train_test_overlap)} rows overlap between Train and Test sets.")
            
        if val_test_overlap:
            has_leakage = True
            leakage_details.append(f"{len(val_test_overlap)} rows overlap between Validation and Test sets.")
            
        if has_leakage:
            error_msg = f"Data Leakage Verification Failed: " + " ".join(leakage_details)
            logger.error(error_msg)
            raise ValueError(error_msg)
            
        logger.info("Data Leakage Check Passed: 0 overlapping records found between splits.")
        return False
