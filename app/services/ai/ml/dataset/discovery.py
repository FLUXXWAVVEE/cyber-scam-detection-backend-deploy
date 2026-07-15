import os
import logging
from typing import List, Dict, Any, Tuple
from app.services.ai.ml.dataset.manifest import load_manifest, DatasetManifest
from app.services.ai.ml.dataset.zip_ingest import ZipDatasetIngester
from app.services.ai.ml.dataset.manifest_generator import DatasetManifestGenerator

logger = logging.getLogger("app.services.ai.ml.dataset.discovery")

class DatasetDiscoveryManager:
    """Discovers raw datasets, auto-extracts ZIP archives, and generates/validates manifests inside datasets/raw/."""
    
    def __init__(self, base_dir: str = "datasets"):
        self.base_dir = base_dir
        self.raw_dir = os.path.join(base_dir, "raw")
        self.processed_dir = os.path.join(base_dir, "processed")
        self.merged_dir = os.path.join(base_dir, "merged")
        self.versions_dir = os.path.join(base_dir, "versions")
        self.reports_dir = os.path.join(base_dir, "reports")
        self.manifests_dir = os.path.join(base_dir, "manifests")
        
    def ensure_directories_exist(self):
        """Creates the datasets workspace directory layout structure if missing."""
        directories = [
            self.raw_dir,
            self.processed_dir,
            self.merged_dir,
            self.versions_dir,
            self.reports_dir,
            self.manifests_dir
        ]
        # Include default subfolders for raw categories
        default_categories = [
            "sms_spam", "email_phishing", "phishing_websites", "financial_fraud",
            "banking_scams", "whatsapp_scams", "qr_scams", "investment_scams",
            "government_scams", "technical_support_scams", "custom"
        ]
        
        for d in directories:
            os.makedirs(d, exist_ok=True)
            
        for cat in default_categories:
            os.makedirs(os.path.join(self.raw_dir, cat), exist_ok=True)
            
        logger.info(f"Verified dataset workspace directories layout inside '{self.base_dir}'")

    def discover_datasets(self) -> List[Tuple[str, str, DatasetManifest]]:
        """Extracts ZIP archives, automatically generates/repairs manifests, and discovers datasets.
        
        Returns:
            List of Tuples: (dataset_file_path, directory_name, DatasetManifest)
        """
        self.ensure_directories_exist()
        
        # 1. Process ZIP archives automatically
        ingester = ZipDatasetIngester(self.raw_dir)
        ingest_res = ingester.process_raw_archives()
        logger.info(f"ZIP Ingestion Complete: {ingest_res.get('extracted')} extracted, {ingest_res.get('skipped')} skipped, {len(ingest_res.get('failures', []))} failures.")
        
        discovered = []
        manifest_generator = DatasetManifestGenerator(self.reports_dir)
        
        # Scan files recursively inside raw/
        valid_exts = (".csv", ".json", ".arff", ".txt", ".xlsx", ".xls", ".parquet", ".pq")
        
        for root, dirs, files in os.walk(self.raw_dir):
            # Ignore special hidden folders or reports directories
            if os.path.basename(root).startswith("."):
                continue
                
            for file in files:
                _, ext = os.path.splitext(file.lower())
                if ext in valid_exts and file not in ("manifest.json", "manifest.yaml"):
                    full_path = os.path.join(root, file)
                    dir_name = os.path.basename(root)
                    
                    try:
                        # Auto-generate or repair manifest.yaml in the parent directory
                        manifest = manifest_generator.generate_or_repair_manifest(full_path, dir_name)
                        
                        if manifest and manifest.enabled:
                            discovered.append((full_path, dir_name, manifest))
                            logger.info(f"Discovered dataset file: {file} in folder {dir_name} with manifest '{manifest.name}'")
                        else:
                            logger.info(f"Skipping dataset {file} as manifest is disabled.")
                    except Exception as e:
                        logger.error(f"Error processing dataset manifest for {file}: {str(e)}", exc_info=True)
                        
        return discovered
