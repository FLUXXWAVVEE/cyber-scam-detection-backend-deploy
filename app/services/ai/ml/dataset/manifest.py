import os
import yaml
import json
import logging
from typing import Optional, Dict, Any

logger = logging.getLogger("app.services.ai.ml.dataset.manifest")

class DatasetManifest:
    """Represents a dataset's mapping manifest metadata specification."""
    
    def __init__(
        self,
        name: str,
        description: str,
        source: str,
        version: str,
        enabled: bool,
        dataset_type: str,
        text_column: str,
        label_column: str,
        feature_columns: Optional[list] = None,
        schema_version: str = "1.0.0"
    ):
        self.name = name
        self.description = description
        self.source = source
        self.version = version
        self.enabled = enabled
        self.dataset_type = dataset_type.upper()  # e.g., TEXT_SCAM, URL_PHISHING
        self.text_column = text_column
        self.label_column = label_column
        self.feature_columns = feature_columns if feature_columns is not None else []
        self.schema_version = schema_version

def load_manifest(directory_path: str) -> Optional[DatasetManifest]:
    """Auto-detects and parses manifest.yaml or manifest.json in the dataset folder.
    
    Returns:
        DatasetManifest object if found and valid, otherwise None.
    """
    manifest_yaml = os.path.join(directory_path, "manifest.yaml")
    manifest_json = os.path.join(directory_path, "manifest.json")
    
    data = None
    if os.path.exists(manifest_yaml):
        try:
            with open(manifest_yaml, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except Exception as e:
            logger.error(f"Failed to parse manifest.yaml in {directory_path}: {str(e)}")
            return None
    elif os.path.exists(manifest_json):
        try:
            with open(manifest_json, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as e:
            logger.error(f"Failed to parse manifest.json in {directory_path}: {str(e)}")
            return None
            
    if not data:
        logger.debug(f"No manifest found in {directory_path}")
        return None
        
    try:
        # Resolve text_column if it is a dictionary
        text_col_val = data.get("text_column", "text")
        if isinstance(text_col_val, dict):
            text_column_name = str(text_col_val.get("name", "text"))
        else:
            text_column_name = str(text_col_val)
            
        # Resolve label_column if it is a dictionary
        label_col_val = data.get("label_column", "label")
        if isinstance(label_col_val, dict):
            label_column_name = str(label_col_val.get("name", "label"))
        else:
            label_column_name = str(label_col_val)

        return DatasetManifest(
            name=data.get("name", "Unknown Dataset"),
            description=data.get("description", ""),
            source=data.get("source", ""),
            version=str(data.get("version", "1.0.0")),
            enabled=bool(data.get("enabled", True)),
            dataset_type=str(data.get("dataset_type", "TEXT_SCAM")),
            text_column=text_column_name,
            label_column=label_column_name,
            feature_columns=data.get("feature_columns", []),
            schema_version=str(data.get("schema_version", "1.0.0"))
        )
    except Exception as e:
        logger.error(f"Invalid manifest data fields in {directory_path}: {str(e)}")
        return None
