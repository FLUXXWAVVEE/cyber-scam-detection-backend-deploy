import os
import json
import hashlib
import zipfile
import logging
from typing import Dict, Any, Set

logger = logging.getLogger("app.services.ai.ml.dataset.zip_ingest")

class ZipDatasetIngester:
    """Manages secure and robust auto-extraction of ZIP archives in raw datasets directories."""
    
    def __init__(self, raw_dir: str = "datasets/raw"):
        self.raw_dir = raw_dir
        self.registry_path = os.path.join(self.raw_dir, ".extracted_zips.json")
        self.extracted_hashes = self._load_registry()
        
    def _load_registry(self) -> Dict[str, str]:
        if os.path.exists(self.registry_path):
            try:
                with open(self.registry_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        return data
            except Exception as e:
                logger.error(f"Failed to read zip registry file {self.registry_path}: {str(e)}")
        return {}
        
    def _save_registry(self):
        try:
            with open(self.registry_path, "w", encoding="utf-8") as f:
                json.dump(self.extracted_hashes, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to write zip registry file {self.registry_path}: {str(e)}")

    def _compute_sha256(self, file_path: str) -> str:
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()

    def process_raw_archives(self) -> Dict[str, Any]:
        """Scans the raw directory recursively, extracts new zip archives, and returns details."""
        if not os.path.exists(self.raw_dir):
            os.makedirs(self.raw_dir, exist_ok=True)
            return {"extracted": 0, "skipped": 0, "failures": []}
            
        extracted_count = 0
        skipped_count = 0
        failures = []
        
        for root, _, files in os.walk(self.raw_dir):
            for file in files:
                if file.lower().endswith(".zip"):
                    zip_path = os.path.join(root, file)
                    try:
                        # 1. Compute SHA256
                        zip_hash = self._compute_sha256(zip_path)
                        
                        # 2. Check if already extracted (by hash)
                        if zip_hash in self.extracted_hashes:
                            logger.info(f"ZIP archive {file} already extracted (hash matches registry). Skipping.")
                            skipped_count += 1
                            continue
                            
                        # 3. Verify archive integrity and check password protection
                        with zipfile.ZipFile(zip_path, "r") as zf:
                            # Test zip integrity
                            bad_file = zf.testzip()
                            if bad_file:
                                failures.append({"file": file, "reason": f"Corrupted file in archive: {bad_file}"})
                                logger.error(f"ZIP archive {file} is corrupted. File: {bad_file}")
                                continue
                                
                            # Check password protection (encrypted flag)
                            is_encrypted = False
                            for zinfo in zf.infolist():
                                if zinfo.flag_bits & 0x1:
                                    is_encrypted = True
                                    break
                                    
                            if is_encrypted:
                                failures.append({"file": file, "reason": "Password protected ZIP archive."})
                                logger.error(f"ZIP archive {file} is password protected and cannot be extracted.")
                                continue
                                
                            # 4. Extract
                            target_folder_name = os.path.splitext(file)[0]
                            extract_path = os.path.join(root, target_folder_name)
                            os.makedirs(extract_path, exist_ok=True)
                            
                            logger.info(f"Extracting ZIP archive {file} to {extract_path}...")
                            zf.extractall(extract_path)
                            
                            # Update registry
                            self.extracted_hashes[zip_hash] = zip_path
                            self._save_registry()
                            extracted_count += 1
                            logger.info(f"Successfully extracted {file}.")
                            
                    except Exception as e:
                        failures.append({"file": file, "reason": f"Unexpected error: {str(e)}"})
                        logger.error(f"Failed to process ZIP archive {file}: {str(e)}", exc_info=True)
                        
        return {
            "extracted": extracted_count,
            "skipped": skipped_count,
            "failures": failures
        }
