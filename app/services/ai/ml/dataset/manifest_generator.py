import os
import yaml
import logging
from typing import Dict, Any, Tuple, Optional
from app.services.ai.ml.dataset.manifest import DatasetManifest, load_manifest
from app.services.ai.ml.dataset.inspector import DatasetInspector

logger = logging.getLogger("app.services.ai.ml.dataset.manifest_generator")

class DatasetManifestGenerator:
    """Manages automatic schema discovery, manifest generation, and auto-repairing of metadata mapping specifications."""
    
    def __init__(self, reports_dir: str = "datasets/reports"):
        self.inspector = DatasetInspector(reports_dir)
        
    def generate_or_repair_manifest(self, file_path: str, dataset_name: str) -> DatasetManifest:
        """Inspects dataset file, generates manifest.yaml if missing, and validates/repairs if exists."""
        dir_path = os.path.dirname(file_path)
        manifest_yaml_path = os.path.join(dir_path, "manifest.yaml")
        
        # Run inspection to get metadata headers
        inspect_report = self.inspector.inspect_dataset(file_path, dataset_name)
        headers = inspect_report.get("columns", [])
        
        if not os.path.exists(manifest_yaml_path):
            logger.info(f"Manifest missing for {dataset_name}. Generating automatically...")
            
            text_column_info = {
                "name": inspect_report.get("text_column", "text"),
                "confidence": inspect_report.get("text_column_confidence", 1.0),
                "method": inspect_report.get("text_column_method", "semantic_scoring")
            }
            
            manifest_data = {
                "name": dataset_name,
                "description": f"Auto-generated manifest metadata mapping configuration for {dataset_name}.",
                "source": "Auto-Generated",
                "version": "1.0.0",
                "enabled": True,
                "dataset_type": inspect_report.get("inferred_dataset_type", "TEXT_SCAM"),
                "text_column": text_column_info,
                "label_column": inspect_report.get("label_column", "label"),
                "url_column": inspect_report.get("url_column"),
                "needs_review": inspect_report.get("needs_review", False),
                "schema_version": "1.0.0",
                "statistics": {
                    "inferred_rows": inspect_report.get("total_rows_inferred", 0),
                    "encoding": inspect_report.get("encoding", "utf-8"),
                    "delimiter": inspect_report.get("delimiter", ",")
                }
            }
            
            try:
                with open(manifest_yaml_path, "w", encoding="utf-8") as f:
                    yaml.dump(manifest_data, f, default_flow_style=False)
                logger.info(f"Generated manifest.yaml at {manifest_yaml_path}")
            except Exception as e:
                logger.error(f"Failed to generate manifest.yaml at {manifest_yaml_path}: {str(e)}")
                
            return DatasetManifest(
                name=manifest_data["name"],
                description=manifest_data["description"],
                source=manifest_data["source"],
                version=manifest_data["version"],
                enabled=manifest_data["enabled"],
                dataset_type=manifest_data["dataset_type"],
                text_column=text_column_info["name"],
                label_column=manifest_data["label_column"]
            )
            
        else:
            # Manifest exists: validate and repair if columns don't match headers
            logger.info(f"Manifest exists for {dataset_name}. Validating headers...")
            manifest = load_manifest(dir_path)
            if not manifest:
                logger.warning(f"Failed to load existing manifest. Overwriting with clean auto-generation...")
                os.remove(manifest_yaml_path)
                return self.generate_or_repair_manifest(file_path, dataset_name)
                
            repaired = False
            # Check if columns are in headers
            if manifest.text_column not in headers:
                new_text_col = inspect_report.get("text_column", "text")
                logger.warning(
                    f"Validation Warning: Text column '{manifest.text_column}' not found in headers for {dataset_name}. "
                    f"Auto-repairing to '{new_text_col}'"
                )
                manifest.text_column = new_text_col
                repaired = True
                
            if manifest.label_column not in headers:
                new_label_col = inspect_report.get("label_column", "label")
                logger.warning(
                    f"Validation Warning: Label column '{manifest.label_column}' not found in headers for {dataset_name}. "
                    f"Auto-repairing to '{new_label_col}'"
                )
                manifest.label_column = new_label_col
                repaired = True
                
            if repaired:
                try:
                    # Keep backup of the manual/previous manifest
                    backup_path = manifest_yaml_path + ".bak"
                    import shutil
                    if os.path.exists(manifest_yaml_path):
                        shutil.copy2(manifest_yaml_path, backup_path)
                        logger.info(f"Preserved manual manifest backup at {backup_path}")
                except Exception as e:
                    logger.error(f"Failed to create manifest backup: {str(e)}")

                try:
                    with open(manifest_yaml_path, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f) or {}
                    
                    # Update text_column to be a dictionary representing the repaired inference
                    data["text_column"] = {
                        "name": manifest.text_column,
                        "confidence": inspect_report.get("text_column_confidence", 1.0),
                        "method": inspect_report.get("text_column_method", "semantic_scoring")
                    }
                    data["label_column"] = manifest.label_column
                    if inspect_report.get("needs_review"):
                        data["needs_review"] = True
                        
                    with open(manifest_yaml_path, "w", encoding="utf-8") as f:
                        yaml.dump(data, f, default_flow_style=False)
                    logger.info(f"Successfully repaired manifest.yaml at {manifest_yaml_path}")
                except Exception as e:
                    logger.error(f"Failed to save repaired manifest.yaml: {str(e)}")
                    
            return manifest
