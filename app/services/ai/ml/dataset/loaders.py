import csv
import json
import sys
import logging
from typing import List, Dict, Any
from app.services.ai.ml.dataset.interfaces import DatasetLoaderInterface

logger = logging.getLogger("app.services.ai.ml.dataset.loaders")

def increase_csv_field_limit():
    """Sets Python's csv field size limit safely to prevent C-long conversion overflows on Windows."""
    max_limit = sys.maxsize
    while max_limit > 131072:
        try:
            csv.field_size_limit(max_limit)
            break
        except OverflowError:
            max_limit = int(max_limit / 10)

class CSVLoader(DatasetLoaderInterface):
    """Loads CSV files using python-native CSV readers."""
    
    def load(self, file_path: str, text_col: str, label_col: str) -> List[Dict[str, Any]]:
        increase_csv_field_limit()
        records = []
        with open(file_path, mode="r", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            row_num = 1  # 1 for headers
            while True:
                try:
                    row = next(reader)
                    row_num += 1
                except StopIteration:
                    break
                except csv.Error as e:
                    logger.warning(f"Skipping malformed row in CSV '{file_path}': {str(e)}")
                    continue
                except Exception as e:
                    logger.warning(f"Skipping unexpected row error in CSV '{file_path}': {str(e)}")
                    continue
                    
                if len(records) >= 5000:
                    break
                records.append({
                    "raw_text": row.get(text_col),
                    "raw_label": row.get(label_col),
                    "original_row_number": row_num,
                    "complete_original_row": dict(row)
                })
        return records

class JSONLoader(DatasetLoaderInterface):
    """Loads JSON datasets expecting a list of objects or key-value map."""
    
    def load(self, file_path: str, text_col: str, label_col: str) -> List[Dict[str, Any]]:
        with open(file_path, mode="r", encoding="utf-8") as f:
            data = json.load(f)
            
        if not isinstance(data, list):
            raise ValueError("JSON dataset root must be a list of records.")
            
        records = []
        for idx, row in enumerate(data):
            if len(records) >= 5000:
                break
            records.append({
                "raw_text": row.get(text_col),
                "raw_label": row.get(label_col),
                "original_row_number": idx + 1,
                "complete_original_row": dict(row) if isinstance(row, dict) else {"value": row}
            })
        return records

class ARFFLoader(DatasetLoaderInterface):
    """Native dependency-free parser for Weka ARFF data file formats."""
    
    def load(self, file_path: str, text_col: str, label_col: str) -> List[Dict[str, Any]]:
        increase_csv_field_limit()
        records = []
        in_data_section = False
        
        with open(file_path, mode="r", encoding="utf-8") as f:
            line_num = 0
            for line in f:
                line_num += 1
                line = line.strip()
                if not line or line.startswith("%"):
                    continue
                    
                if line.lower().startswith("@data"):
                    in_data_section = True
                    continue
                    
                if in_data_section:
                    # Parse CSV-like structure for ARFF attributes
                    # Strip single/double quotes from values
                    parts = []
                    try:
                        reader = csv.reader([line])
                        for row in reader:
                            parts = row
                    except csv.Error as e:
                        logger.warning(f"Skipping malformed row in ARFF '{file_path}': {str(e)}")
                        continue
                    except Exception as e:
                        logger.warning(f"Skipping unexpected row error in ARFF '{file_path}': {str(e)}")
                        continue
                        
                    if len(parts) >= 2:
                        if len(records) >= 5000:
                            break
                        # Assumes format has text as first column, label as last column
                        # or maps based on positional column guesses
                        records.append({
                            "raw_text": parts[0].strip("'\""),
                            "raw_label": parts[-1].strip("'\""),
                            "original_row_number": line_num,
                            "complete_original_row": {"raw_line": line, "parsed_parts": parts}
                        })
        return records

class TXTLoader(DatasetLoaderInterface):
    """Loads TXT files segmenting line-by-line, matching format: [label]\\t[text] or similar."""
    
    def load(self, file_path: str, text_col: str, label_col: str) -> List[Dict[str, Any]]:
        records = []
        with open(file_path, mode="r", encoding="utf-8") as f:
            line_num = 0
            for line in f:
                if len(records) >= 5000:
                    break
                line_num += 1
                line = line.strip()
                if not line:
                    continue
                # Expect tab separation or label prefix: "scam: message body"
                if "\t" in line:
                    parts = line.split("\t", 1)
                    records.append({
                        "raw_text": parts[1].strip(),
                        "raw_label": parts[0].strip(),
                        "original_row_number": line_num,
                        "complete_original_row": {"raw_line": line}
                    })
                elif ":" in line:
                    parts = line.split(":", 1)
                    records.append({
                        "raw_text": parts[1].strip(),
                        "raw_label": parts[0].strip(),
                        "original_row_number": line_num,
                        "complete_original_row": {"raw_line": line}
                    })
                else:
                    # Unlabeled raw text fallback
                    records.append({
                        "raw_text": line,
                        "raw_label": "unknown",
                        "original_row_number": line_num,
                        "complete_original_row": {"raw_line": line}
                    })
        return records

class ExcelLoader(DatasetLoaderInterface):
    """Excel xlsx/xls data loader wrapper (Lazy loads pandas and openpyxl)."""
    
    def load(self, file_path: str, text_col: str, label_col: str) -> List[Dict[str, Any]]:
        try:
            import pandas as pd
        except ImportError:
            raise ImportError(
                "Pandas and openpyxl libraries are required to load Excel datasets. "
                "Please run: pip install pandas openpyxl"
            )
            
        df = pd.read_excel(file_path)
        records = []
        for _, row in df.iterrows():
            if len(records) >= 5000:
                break
            records.append({
                "raw_text": str(row.get(text_col, "")),
                "raw_label": str(row.get(label_col, ""))
            })
        return records

class ParquetLoader(DatasetLoaderInterface):
    """Parquet binary dataset loader wrapper (Lazy loads pandas and pyarrow)."""
    
    def load(self, file_path: str, text_col: str, label_col: str) -> List[Dict[str, Any]]:
        try:
            import pandas as pd
        except ImportError:
            raise ImportError(
                "Pandas and pyarrow libraries are required to load Parquet datasets. "
                "Please run: pip install pandas pyarrow"
            )
            
        df = pd.read_parquet(file_path)
        records = []
        for _, row in df.iterrows():
            if len(records) >= 5000:
                break
            records.append({
                "raw_text": str(row.get(text_col, "")),
                "raw_label": str(row.get(label_col, ""))
            })
        return records
