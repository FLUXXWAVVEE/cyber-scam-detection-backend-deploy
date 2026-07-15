import os
import csv
import json
import sys
import logging
from typing import Dict, Any, List, Optional, Tuple

logger = logging.getLogger("app.services.ai.ml.dataset.inspector")

def increase_csv_field_limit():
    """Sets Python's csv field size limit safely to prevent C-long conversion overflows on Windows."""
    max_limit = sys.maxsize
    while max_limit > 131072:
        try:
            csv.field_size_limit(max_limit)
            break
        except OverflowError:
            max_limit = int(max_limit / 10)

class DatasetInspector:
    """Performs zero-manual-config metadata inference, column role mapping, and dataset type classification."""
    
    def __init__(self, reports_dir: str = "datasets/reports"):
        self.reports_dir = reports_dir
        os.makedirs(self.reports_dir, exist_ok=True)
        
    def detect_encoding_and_delimiter(self, file_path: str) -> Tuple[str, str]:
        """Guesses file encoding and column separator delimiter."""
        encodings = ["utf-8-sig", "utf-8", "latin-1", "cp1252"]
        delimiters = [",", "\t", ";", "|"]
        
        best_enc = "utf-8"
        best_delim = ","
        
        # Detect encoding
        for enc in encodings:
            try:
                with open(file_path, "r", encoding=enc) as f:
                    f.read(4096)
                best_enc = enc
                break
            except UnicodeDecodeError:
                continue
                
        # Detect delimiter
        try:
            with open(file_path, "r", encoding=best_enc) as f:
                head = "".join([f.readline() for _ in range(5)])
                if head:
                    delim_counts = {d: head.count(d) for d in delimiters}
                    best_delim = max(delim_counts, key=delim_counts.get)
                    if delim_counts[best_delim] == 0:
                        best_delim = ","
        except Exception:
            pass
            
        return best_enc, best_delim

    def inspect_dataset(self, file_path: str, dataset_name: str) -> Dict[str, Any]:
        """Automatically parses a sample of the file, infers columns, stats, and types.
        
        Analyzes first 1000 lines if large, otherwise full file.
        """
        logger.info(f"Inspecting dataset: {file_path}...")
        enc, delim = self.detect_encoding_and_delimiter(file_path)
        
        _, ext = os.path.splitext(file_path.lower())
        
        # 1. Parse raw sample records
        raw_rows = []
        total_rows_est = 0
        
        try:
            if ext == ".csv":
                increase_csv_field_limit()
                with open(file_path, "r", encoding=enc) as f:
                    reader = csv.DictReader(f, delimiter=delim)
                    # Read all to count total rows, keep sample
                    while True:
                        try:
                            row = next(reader)
                        except StopIteration:
                            break
                        except csv.Error as e:
                            logger.warning(f"Skipping malformed row during CSV inspection of '{file_path}': {str(e)}")
                            continue
                        except Exception as e:
                            logger.warning(f"Skipping unexpected row error during CSV inspection of '{file_path}': {str(e)}")
                            continue
                        total_rows_est += 1
                        if len(raw_rows) < 1000:
                            raw_rows.append(row)
            elif ext == ".json":
                with open(file_path, "r", encoding=enc) as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        total_rows_est = len(data)
                        raw_rows = data if total_rows_est <= 1000 else data[:1000]
            elif ext in (".arff", ".arf"):
                increase_csv_field_limit()
                in_data = False
                with open(file_path, "r", encoding=enc) as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("%"):
                            continue
                        if line.lower().startswith("@data"):
                            in_data = True
                            continue
                        if in_data:
                            total_rows_est += 1
                            if len(raw_rows) < 1000:
                                # Mock row matching schema values
                                try:
                                    parts = [p.strip("'\"") for p in next(csv.reader([line]))]
                                    raw_rows.append({f"col_{i}": p for i, p in enumerate(parts)})
                                except csv.Error as e:
                                    logger.warning(f"Skipping malformed row during ARFF inspection of '{file_path}': {str(e)}")
                                    continue
                                except Exception as e:
                                    logger.warning(f"Skipping unexpected row error during ARFF inspection of '{file_path}': {str(e)}")
                                    continue
            elif ext == ".txt":
                with open(file_path, "r", encoding=enc) as f:
                    for line in f:
                        if line.strip():
                            total_rows_est += 1
                            if len(raw_rows) < 1000:
                                if "\t" in line:
                                    parts = line.split("\t", 1)
                                    raw_rows.append({"label": parts[0].strip(), "text": parts[1].strip()})
                                else:
                                    raw_rows.append({"text": line.strip()})
            elif ext in (".xlsx", ".xls", ".parquet", ".pq"):
                # Use pandas loader if installed, fallback to empty
                try:
                    import pandas as pd
                    if ext in (".xlsx", ".xls"):
                        df = pd.read_excel(file_path)
                    else:
                        df = pd.read_parquet(file_path)
                    total_rows_est = len(df)
                    df_sample = df.head(1000)
                    raw_rows = df_sample.to_dict(orient="records")
                except ImportError:
                    logger.warning("Pandas not available for inspecting Excel/Parquet files.")
            else:
                raise ValueError(f"Unknown extension: {ext}")
        except Exception as e:
            logger.error(f"Failed to load records for inspection on {file_path}: {str(e)}")
            raise e

        # Ensure raw_rows are dictionaries
        raw_rows = [r for r in raw_rows if isinstance(r, dict)]
        if not raw_rows:
            return {
                "dataset_name": dataset_name,
                "is_valid": False,
                "error": "No records found or file parsing failed."
            }

        headers = list(raw_rows[0].keys())
        
        # 2. Heuristically score and select key columns
        text_column, confidence, method, scores_report, needs_review = self._infer_text_column_semantic(raw_rows, headers)
        label_column = self._infer_label_column(raw_rows, headers)
        url_column = self._infer_url_column(raw_rows, headers)
        
        # 3. Infer dataset type
        inferred_type = self._classify_dataset_type(file_path, headers, raw_rows, text_column, url_column)
        
        # 4. Generate statistics report
        duplicate_count = 0
        missing_count = 0
        seen_vals = set()
        
        for r in raw_rows:
            val = r.get(text_column)
            if val is None:
                missing_count += 1
            else:
                val_str = str(val).strip()
                if val_str in seen_vals:
                    duplicate_count += 1
                seen_vals.add(val_str)
                
        sample_size = len(raw_rows)
        duplicate_ratio = round(duplicate_count / sample_size, 4) if sample_size > 0 else 0.0
        missing_ratio = round(missing_count / sample_size, 4) if sample_size > 0 else 0.0
        
        report = {
            "dataset_name": dataset_name,
            "file_path": file_path,
            "encoding": enc,
            "delimiter": delim,
            "total_rows_inferred": total_rows_est,
            "sample_size_inspected": sample_size,
            "text_column": text_column,
            "text_column_confidence": confidence,
            "text_column_method": method,
            "needs_review": needs_review,
            "scores_report": scores_report,
            "label_column": label_column,
            "url_column": url_column,
            "inferred_dataset_type": inferred_type,
            "duplicate_ratio": duplicate_ratio,
            "missing_ratio": missing_ratio,
            "columns": headers
        }
        
        # Save to reports
        clean_name = dataset_name.replace("/", "_").replace("\\", "_")
        report_path = os.path.join(self.reports_dir, f"inspect_{clean_name}_report.json")
        try:
            with open(report_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to write inspection report: {str(e)}")
            
        return report

    def _infer_text_column(self, rows: List[Dict[str, Any]], headers: List[str]) -> str:
        """Finds column with longest string values and matching text keywords."""
        best_col, _, _, _, _ = self._infer_text_column_semantic(rows, headers)
        return best_col

    def _infer_text_column_semantic(
        self,
        rows: List[Dict[str, Any]],
        headers: List[str]
    ) -> Tuple[str, float, str, Dict[str, Any], bool]:
        """Finds the text column using multi-factor semantic scoring."""
        import re
        
        # Standard English stop words
        STOP_WORDS = {
            "the", "is", "and", "to", "of", "a", "in", "that", "it", "you", 
            "for", "on", "with", "as", "this", "are", "by", "or", "an"
        }
        
        # Email keywords
        EMAIL_KEYWORDS = {
            "dear", "hello", "regards", "click here", "verify", "bank", "otp", 
            "account", "payment", "invoice", "login", "password", "update", "support"
        }
        
        scores = {}
        detailed_reports = {}
        
        for h in headers:
            score = 0.0
            
            # Fetch non-null values
            vals = []
            for r in rows:
                v = r.get(h)
                if v is not None:
                    vals.append(str(v))
                    
            if not vals:
                scores[h] = -999.0
                detailed_reports[h] = {"score": -999.0}
                continue
                
            # 1. Average & Median text length
            lengths = [len(v) for v in vals]
            avg_len = sum(lengths) / len(lengths)
            lengths_sorted = sorted(lengths)
            median_len = lengths_sorted[len(lengths_sorted) // 2]
            
            # Length rewards & penalties
            if avg_len < 10:
                score -= 150.0
            else:
                score += min(avg_len * 0.5, 300.0)
                
            if median_len < 8:
                score -= 100.0
            else:
                score += min(median_len * 0.5, 200.0)
                
            # Tokenize for lexical features
            words_per_val = [re.findall(r"\b\w+\b", v.lower()) for v in vals]
            total_words_list = [len(w) for w in words_per_val]
            avg_words = sum(total_words_list) / len(total_words_list) if total_words_list else 0.0
            
            all_words_flat = [w for sublist in words_per_val for w in sublist]
            total_words_count = len(all_words_flat)
            unique_words_count = len(set(all_words_flat))
            
            # 3. Vocabulary richness
            lexical_diversity = unique_words_count / total_words_count if total_words_count > 0 else 0.0
            if total_words_count > 50:
                if 0.1 <= lexical_diversity <= 0.85:
                    score += 50.0
                elif lexical_diversity < 0.05:
                    score -= 150.0
                    
            # 4. Percentage of unique values
            unique_cells_count = len(set(vals))
            uniqueness_ratio = unique_cells_count / len(vals)
            if uniqueness_ratio > 0.8:
                score += 100.0
            elif uniqueness_ratio < 0.1:
                score -= 150.0
                
            # 5. Multi-word density
            if avg_words > 8.0:
                score += 100.0
            elif avg_words > 3.0:
                score += 50.0
            elif avg_words <= 1.5:
                score -= 150.0
                
            # 6. Sentence structure density
            char_count = sum(len(v) for v in vals)
            struct_chars_count = sum(v.count(".") + v.count(",") + v.count("!") + v.count("?") + v.count(";") + v.count("-") for v in vals)
            structure_density = struct_chars_count / char_count if char_count > 0 else 0.0
            if structure_density > 0.01:
                score += 50.0
                
            # 7. HTML detection
            html_cells = sum(1 for v in vals if any(tag in v.lower() for tag in ("<html>", "<div>", "<table>", "<a href", "<style>", "<p>", "href=")))
            html_ratio = html_cells / len(vals)
            if html_ratio > 0.05:
                score += 200.0
                
            # 8. Email content indicators
            keyword_cells = sum(1 for v in vals if any(kw in v.lower() for kw in EMAIL_KEYWORDS))
            keyword_ratio = keyword_cells / len(vals)
            if keyword_ratio > 0.1:
                score += 150.0
                
            # 9. Alphabetic ratio
            alpha_chars = sum(sum(1 for c in v if c.isalpha()) for v in vals)
            alpha_ratio = alpha_chars / char_count if char_count > 0 else 0.0
            if alpha_ratio > 0.7:
                score += 100.0
            elif alpha_ratio < 0.4:
                score -= 200.0
                
            # 10. Character diversity
            all_chars = set("".join(vals))
            unique_chars_count = len(all_chars)
            if unique_chars_count > 40:
                score += 50.0
            elif unique_chars_count < 15:
                score -= 100.0
                
            # 11. Stop-word frequency
            stop_word_count = sum(1 for w in all_words_flat if w in STOP_WORDS)
            stop_word_ratio = stop_word_count / total_words_count if total_words_count > 0 else 0.0
            if stop_word_ratio > 0.1:
                score += 100.0
            elif stop_word_ratio == 0.0:
                score -= 150.0
                
            # 12. Semantic richness
            if avg_words > 5.0 and lexical_diversity > 0.1 and alpha_ratio > 0.6:
                score += 100.0
                
            # Negative scoring for patterns (UUID, Email, Phone, Number)
            uuid_matches = sum(1 for v in vals if re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", v.strip()))
            email_matches = sum(1 for v in vals if re.match(r"^[^@]+@[^@]+\.[^@]+$", v.strip()))
            phone_matches = sum(1 for v in vals if re.match(r"^\+?[0-9\s\-()]{7,20}$", v.strip()))
            number_matches = sum(1 for v in vals if re.match(r"^-?[0-9.,]+$", v.strip()))
            
            total_matches_ratio = (uuid_matches + email_matches + phone_matches + number_matches) / len(vals)
            if total_matches_ratio > 0.3:
                score -= 250.0
                
            # Header name mapping overrides and bonuses
            h_lower = h.lower()
            if any(k in h_lower for k in ("body", "message", "content", "email_text", "email_body")):
                score += 150.0
            elif any(k in h_lower for k in ("subject", "title")):
                score += 50.0
                
            # Strongly penalize greeting/signature/footer/meta names
            if any(k in h_lower for k in ("greeting", "signature", "footer", "token", "keyword", "reply_to", "sender", "recipient", "name", "address", "domain", "category", "metadata", "id", "uuid", "index", "class", "label", "status", "boolean", "enum")):
                score -= 200.0
                
            # Constant value penalty
            if unique_cells_count == 1:
                score -= 300.0
                
            scores[h] = score
            detailed_reports[h] = {
                "raw_score": score,
                "avg_len": avg_len,
                "median_len": median_len,
                "avg_words": avg_words,
                "lexical_diversity": lexical_diversity,
                "uniqueness_ratio": uniqueness_ratio,
                "alpha_ratio": alpha_ratio,
                "stop_word_ratio": stop_word_ratio,
                "keyword_ratio": keyword_ratio,
                "html_ratio": html_ratio
            }
            
        # Select best candidate
        sorted_candidates = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        best_col, best_score = sorted_candidates[0]
        
        # Calculate confidence
        if len(sorted_candidates) == 1:
            confidence = 1.0
            needs_review = False
        else:
            runner_up_col, runner_up_score = sorted_candidates[1]
            if best_score <= 0:
                confidence = 0.0
            else:
                # Relative margin
                confidence = max(0.0, min(1.0, (best_score - max(0.0, runner_up_score)) / best_score))
            
            # If margin is very small, flag for review
            needs_review = (confidence < 0.20) or (best_score < 50.0)
            
        if needs_review:
            logger.warning(
                f"Low-confidence text column selection for headers {headers}. "
                f"Picked '{best_col}' (score: {best_score:.2f}) over '{runner_up_col}' (score: {runner_up_score:.2f}). "
                f"Confidence: {confidence:.2f}. Marking manifest for review."
            )
            
        return best_col, round(confidence, 4), "semantic_scoring", detailed_reports, needs_review

    def _infer_label_column(self, rows: List[Dict[str, Any]], headers: List[str]) -> str:
        """Finds column containing categorical classification labels."""
        scores = {}
        for h in headers:
            score = 0
            h_lower = h.lower()
            if any(k in h_lower for k in ("label", "class", "v1", "target", "category", "type", "spam", "phishing")):
                score += 100
                
            # Cardinality / Value check
            unique_vals = set()
            for r in rows:
                val = r.get(h)
                if val is not None:
                    unique_vals.add(str(val).strip().lower())
                    
            if len(unique_vals) <= 10:
                score += 50
                # Match values standard classification labels
                if any(v in unique_vals for v in ("spam", "ham", "scam", "safe", "phishing", "legitimate", "1", "0", "true", "false")):
                    score += 100
            else:
                score -= 100  # High cardinality is unlikely a label
                
            scores[h] = score
            
        return max(scores, key=scores.get)

    def _infer_url_column(self, rows: List[Dict[str, Any]], headers: List[str]) -> Optional[str]:
        """Finds column containing URL string values."""
        scores = {}
        for h in headers:
            score = 0
            h_lower = h.lower()
            if any(k in h_lower for k in ("url", "website", "domain", "host", "link")):
                score += 100
                
            # Value checks
            url_matches = 0
            for r in rows:
                val = str(r.get(h) or "")
                if val.startswith("http://") or val.startswith("https://") or "www." in val:
                    url_matches += 1
            if url_matches > len(rows) * 0.3:
                score += 150
                
            scores[h] = score
            
        best = max(scores, key=scores.get)
        return best if scores[best] > 50 else None

    def _classify_dataset_type(
        self,
        file_path: str,
        headers: List[str],
        rows: List[Dict[str, Any]],
        text_column: str,
        url_column: Optional[str]
    ) -> str:
        """Classifies dataset purpose based on headers, values, and directory context."""
        path_lower = file_path.lower()
        
        if "email" in path_lower or "mail" in path_lower:
            return "EMAIL_PHISHING"
        if "sms" in path_lower or "text" in path_lower:
            return "SMS_SPAM"
        if "url" in path_lower or url_column is not None:
            return "URL_PHISHING"
        if "website" in path_lower or "page" in path_lower:
            return "WEBSITE_PHISHING"
        if "fraud" in path_lower or "bank" in path_lower or "transaction" in path_lower:
            return "FINANCIAL_FRAUD"
            
        # Inspect columns list
        h_set = {h.lower() for h in headers}
        if "subject" in h_set or "email_text" in h_set:
            return "EMAIL_PHISHING"
        if "message" in h_set or "sms_text" in h_set:
            return "SMS_SPAM"
            
        return "TEXT_SCAM"
