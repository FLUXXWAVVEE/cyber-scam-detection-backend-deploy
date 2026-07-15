import os
import json
import hashlib
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

from app.services.ai.ml.dataset.discovery import DatasetDiscoveryManager
from app.services.ai.ml.dataset.factory import DatasetLoaderFactory
from app.services.ai.ml.dataset.validator import DatasetValidator
from app.services.ai.ml.dataset.cleaner import DatasetCleaner
from app.services.ai.ml.dataset.grouping import DatasetGroupManager
from app.services.ai.ml.dataset.fingerprint import DatasetFingerprinter
from app.services.ai.ml.dataset.leakage import DataLeakageDetector
from app.services.ai.ml.dataset.splitter import split_dataset
from app.services.ai.ml.feature_store.manager import FeatureStoreManager
from app.services.ai.ml.registry import ModelRegistry
from app.services.ai.ml.training.profile import TrainingProfileManager
from app.services.ai.ml.training.sklearn_strategy import SklearnTrainingStrategy
from app.services.ai.ml.training.pytorch_strategy import PyTorchTrainingStrategy
from app.services.ai.ml.training.onnx_strategy import ONNXTrainingStrategy

logger = logging.getLogger("app.services.ai.ml.training.runner")

class TrainingRunner:
    """Orchestrates secure ZIP ingestion, manifests generation, data grouping, profile loading, and model evaluation."""
    
    def __init__(self, base_dir: str = "datasets", models_dir: str = "models"):
        self.base_dir = base_dir
        self.models_dir = models_dir
        self.discovery = DatasetDiscoveryManager(base_dir)
        self.validator = DatasetValidator()
        self.cleaner = DatasetCleaner()
        self.group_manager = DatasetGroupManager()
        self.fingerprinter = DatasetFingerprinter()
        self.leakage_detector = DataLeakageDetector()
        self.feature_store = FeatureStoreManager(os.path.join(base_dir, "processed", "features_store"))
        self.registry = ModelRegistry(os.path.join(models_dir, "registry.json"))
        self.profile_manager = TrainingProfileManager(os.path.join(base_dir, "..", "training_profiles"))
        
    def run_pipeline(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Executes automated ingestion and multi-model training matching profile settings.
        
        Saves evaluations but does not auto-promote models to active production state.
        """
        logger.info("Initializing automated ML ingestion and training sequence...")
        
        # Ensure directories
        self.discovery.ensure_directories_exist()
        self.profile_manager.ensure_default_profiles_exist()
        
        # 1. Zip extraction and auto-discovery
        discovered = self.discovery.discover_datasets()
        if not discovered:
            logger.warning("No datasets discovered in raw/ folders.")
            return {"status": "no_datasets_discovered"}
            
        # 2. Group by prediction problem types
        grouped = self.group_manager.group_datasets(discovered)
        
        domain_results = {}
        active_groups = [g for g, ds in grouped.items() if ds and g != "UNKNOWN"]
        
        if not active_groups:
            logger.warning("No active datasets found for any targeted prediction group.")
            return {"status": "no_datasets_for_any_group"}
            
        dataset_audit_trail = {}
        
        for target_group in active_groups:
            logger.info(f"--- Starting Training Pipeline for Domain: {target_group} ---")
            active_datasets = grouped[target_group]
            
            # Initial audit for every active dataset file
            for file_path, folder_name, manifest in active_datasets:
                file_name = os.path.basename(file_path)
                try:
                    audit_stats = self._audit_raw_file(file_path, manifest.text_column, manifest.label_column)
                except Exception as e:
                    logger.error(f"Audit failed for dataset file {file_name}: {str(e)}")
                    audit_stats = {"original_rows": 0, "loaded_rows": 0, "skipped_rows": 0}
                
                dataset_audit_trail[file_name] = {
                    "dataset_file_name": file_name,
                    "dataset_folder": folder_name,
                    "assigned_prediction_domain": target_group,
                    "detected_text_column": manifest.text_column,
                    "detected_label_column": manifest.label_column,
                    "original_row_count": audit_stats["original_rows"],
                    "rows_successfully_loaded": audit_stats["loaded_rows"],
                    "malformed_skipped_rows": audit_stats["skipped_rows"],
                    "duplicate_rows_removed": 0,
                    "final_rows_contributed_to_training": 0
                }
            
            # Load matched training profile settings
            profile = self.profile_manager.load_profile(target_group)
            # Merge CLI configs on top of profile defaults
            run_config = {**profile, **config}
            
            # Load and validate compatibility
            manifests = [m for _, _, m in active_datasets]
            if not self.group_manager.verify_group_compatibility(target_group, manifests):
                logger.error(f"Compatibility verification failed for group '{target_group}'. Skipping.")
                continue
                
            # 3. Process, clean, and validate files with error tolerance
            cleaned_records_list: List[Dict[str, Any]] = []
            failures = []
            
            for file_path, folder_name, manifest in active_datasets:
                try:
                    loader = DatasetLoaderFactory.get_loader(file_path)
                    raw_records = loader.load(file_path, manifest.text_column, manifest.label_column)
                    
                    # Validation checks
                    is_valid, val_report = self.validator.validate_records(
                        records=raw_records,
                        dataset_name=manifest.name,
                        reports_dir=os.path.join(self.base_dir, "reports")
                    )
                    
                    # Normalization cleaning
                    cleaned = self.cleaner.clean_records(
                        records=raw_records,
                        dataset_name=manifest.name,
                        processed_dir=os.path.join(self.base_dir, "processed")
                    )
                    
                    for idx, r in enumerate(cleaned):
                        r["channel"] = folder_name.split("_")[0]
                        r["dataset_source"] = manifest.name
                        r["original_dataset_file"] = os.path.basename(file_path)
                        r["original_dataset_folder"] = folder_name
                        r["selected_text_column"] = manifest.text_column
                        r["record_id"] = f"{manifest.name}_{idx}"
                        
                    cleaned_records_list.extend(cleaned)
                    logger.info(f"Processed dataset '{manifest.name}': {len(cleaned)} cleaned records ingested successfully.")
                    
                except Exception as e:
                    logger.error(f"Tolerance check: Dataset failed processing '{file_path}': {str(e)}")
                    failures.append({"file": file_path, "error": str(e)})
                    
            # Write failure report
            if failures:
                failures_path = os.path.join(self.base_dir, "reports", f"{target_group.lower()}_failures_report.json")
                try:
                    with open(failures_path, "w", encoding="utf-8") as f:
                        json.dump(failures, f, indent=2)
                except Exception:
                    pass
                    
            if not cleaned_records_list:
                logger.warning(f"No records ingested after processing all discovered datasets for group '{target_group}'.")
                continue
                
            # 4. Versioning and merging per group prediction target
            version_num = self._get_next_dataset_version(target_group.lower())
            versioned_filename = f"{target_group.lower()}_v{version_num}.json"
            versioned_path = os.path.join(self.base_dir, "versions", versioned_filename)
            
            try:
                with open(versioned_path, "w", encoding="utf-8") as f:
                    json.dump(cleaned_records_list, f, indent=2)
                logger.info(f"Saved versioned dataset to {versioned_path}")
            except Exception as e:
                logger.error(f"Failed to write versioned dataset: {str(e)}")
                
            # Merge to active default target destination
            active_merged_path = os.path.join(self.base_dir, "merged", f"{target_group.lower()}_dataset.json")
            legacy_merged_path = os.path.join(self.base_dir, "merged", "final_training_dataset.json")
            try:
                with open(active_merged_path, "w", encoding="utf-8") as f:
                    json.dump(cleaned_records_list, f, indent=2)
                with open(legacy_merged_path, "w", encoding="utf-8") as f:
                    json.dump(cleaned_records_list, f, indent=2)
                logger.info(f"Saved active merged dataset to {active_merged_path}")
            except Exception as e:
                logger.error(f"Failed to save merged dataset: {str(e)}")
                
            # 5. Fingerprint calculation
            fingerprint = self.fingerprinter.generate_fingerprint(
                file_path=versioned_path,
                records=cleaned_records_list,
                dataset_name=f"{target_group.lower()}_v{version_num}",
                version=f"1.0.{version_num}",
                reports_dir=os.path.join(self.base_dir, "reports")
            )
            dataset_hash = fingerprint["sha256_hash"]
            
            # 6. Train/Val/Test Split
            train_split = run_config.get("train_split", 0.70)
            val_split = run_config.get("val_split", 0.15)
            test_split = run_config.get("test_split", 0.15)
            
            # Generate temporary ingestion debugging report
            self._generate_ingestion_debug_report(active_datasets)
            
            # De-duplicate and verify leakage prior to split
            reports_dir = os.path.join(self.base_dir, "reports")
            deduped_records, _ = self.leakage_detector.prevent_leakage_and_deduplicate(
                records=cleaned_records_list,
                reports_dir=reports_dir,
                min_char_length=run_config.get("min_duplicate_character_length", 30),
                min_word_count=run_config.get("min_duplicate_word_count", 5),
                block_level=run_config.get("duplicate_confidence_block_level", "HIGH")
            )
            
            train_recs, val_recs, test_recs = split_dataset(
                deduped_records,
                train_ratio=train_split,
                val_ratio=val_split,
                test_ratio=test_split
            )
            
            # Update audit trail with deduplication and training subset counts
            for file_path, folder_name, manifest in active_datasets:
                file_name = os.path.basename(file_path)
                if file_name in dataset_audit_trail:
                    count_cleaned = sum(1 for r in cleaned_records_list if r.get("original_dataset_file") == file_name)
                    count_deduped = sum(1 for r in deduped_records if r.get("original_dataset_file") == file_name)
                    count_train = sum(1 for r in train_recs if r.get("original_dataset_file") == file_name)
                    
                    dups_removed = max(0, count_cleaned - count_deduped)
                    dataset_audit_trail[file_name]["duplicate_rows_removed"] = dups_removed
                    dataset_audit_trail[file_name]["final_rows_contributed_to_training"] = count_train
                    
                    # Resolve contribution reason
                    orig = dataset_audit_trail[file_name]["original_row_count"]
                    loaded = dataset_audit_trail[file_name]["rows_successfully_loaded"]
                    
                    reason = "Used successfully"
                    if loaded == 0:
                        reason = "Empty after cleaning or preprocessing"
                    elif count_train == 0:
                        if dups_removed > 0:
                            reason = f"Merged with duplicate records already represented in {target_group}"
                        else:
                            reason = "No records matched train split criteria"
                    elif orig > 5000 and loaded >= 5000:
                        reason = f"Loader cap reached (partial dataset used)"
                    elif dups_removed > 0:
                        reason = "Used successfully (some duplicates removed)"
                        
                    dataset_audit_trail[file_name]["final_contribution_reason"] = reason

            # 7. Check Data Leakage
            self.leakage_detector.detect_leakage(train_recs, val_recs, test_recs)
            
            # 8. Feature store caching
            train_features = self.feature_store.get_or_create_features(
                records=train_recs,
                dataset_hash=f"{target_group.lower()}_{dataset_hash}_train"
            )
            val_features = self.feature_store.get_or_create_features(
                records=val_recs,
                dataset_hash=f"{target_group.lower()}_{dataset_hash}_val"
            )
            
            # 9. Verify Training Strategy is configured
            strategy_name = run_config.get("training_strategy")
            if strategy_name is None:
                # Save legacy merged path
                legacy_merged_path = os.path.join(self.base_dir, "merged", "final_training_dataset.json")
                try:
                    with open(legacy_merged_path, "w", encoding="utf-8") as f:
                        json.dump(cleaned_records_list, f, indent=2)
                except Exception:
                    pass
                domain_results[target_group] = {
                    "status": "training_not_configured",
                    "dataset_version": f"v{version_num}",
                    "records_processed": len(cleaned_records_list)
                }
                continue
                
            new_model_version = run_config.get("model_version", f"1.0.{version_num}")
            new_experiment_id = run_config.get("experiment_id", f"run_{version_num:03d}")
            
            try:
                self.registry.validate_registry_before_training(
                    new_model_version=new_model_version,
                    new_dataset_version=f"v{version_num}",
                    new_experiment_id=new_experiment_id,
                    framework=strategy_name,
                    domain=target_group
                )
                
                strategy = self._resolve_strategy(strategy_name)
                if not strategy:
                    raise ValueError(f"Unsupported training strategy framework config: '{strategy_name}'")
                    
                # 10. Execute training strategy (which compares candidates)
                run_config["experiment_id"] = new_experiment_id
                run_config["models_dir"] = self.models_dir
                
                run_results = strategy.train(train_features, val_features, run_config)
                
                # 11. Save experiment run outputs (No auto-promotion in registry)
                exp_dir = os.path.join(self.models_dir, "experiments", target_group, new_experiment_id)
                os.makedirs(exp_dir, exist_ok=True)
                
                # Export best model pickle file
                model_path = os.path.join(exp_dir, f"model_{new_model_version}.pkl")
                with open(model_path, "wb") as f:
                    f.write(run_results["model_bytes"])
                    
                # Export comparison report
                comparison_report = {
                    "experiment_id": new_experiment_id,
                    "dataset_version": f"v{version_num}",
                    "primary_metric": run_config.get("primary_metric", "f1"),
                    "best_model_recommendation": run_results["algorithm"],
                    "comparisons": run_results["comparison"],
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }
                
                with open(os.path.join(exp_dir, "model_comparison.json"), "w", encoding="utf-8") as f:
                    json.dump(comparison_report, f, indent=2)
                    
                # Write general metadata and feature list keys shape
                eval_report = {
                    "experiment_id": new_experiment_id,
                    "model_version": new_model_version,
                    "dataset_version": f"v{version_num}",
                    "strategy": strategy_name,
                    "best_algorithm": run_results["algorithm"],
                    "config": run_config,
                    "metrics": run_results["metrics"],
                    "feature_importance": run_results["feature_importance"],
                    "feature_keys": run_results["feature_keys"],
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }
                
                with open(os.path.join(exp_dir, "metadata.json"), "w", encoding="utf-8") as f:
                    json.dump(eval_report, f, indent=2)
                    
                with open(os.path.join(exp_dir, "metrics.json"), "w", encoding="utf-8") as f:
                    json.dump(run_results["metrics"], f, indent=2)
                    
                # Save comparison report under datasets reports folder
                merged_rep_name = f"{target_group.lower()}_run_comparison.json"
                with open(os.path.join(self.base_dir, "reports", merged_rep_name), "w", encoding="utf-8") as f:
                    json.dump(comparison_report, f, indent=2)
                    
                model_hash = hashlib.sha256(run_results["model_bytes"]).hexdigest()
                
                # 12. Register model metadata (explicitly mark 'trained' state, NOT 'production')
                self.registry.register_new_model_run(
                    version=new_model_version,
                    framework=strategy_name,
                    dataset_version=f"v{version_num}",
                    metrics=run_results["metrics"],
                    file_hash=model_hash,
                    experiment_id=new_experiment_id,
                    feature_keys=run_results["feature_keys"],
                    threshold=run_config.get("threshold", 0.5),
                    lifecycle_state="trained",
                    domain=target_group
                )
                
                domain_results[target_group] = {
                    "status": "completed",
                    "experiment_id": new_experiment_id,
                    "dataset_version": f"v{version_num}",
                    "metrics": run_results["metrics"],
                    "best_algorithm": run_results["algorithm"]
                }
                
                logger.info(f"--- Completed Training for Domain: {target_group} ---")
            except (ImportError, ModuleNotFoundError):
                raise
            except Exception as e:
                logger.error(f"Failed to train prediction domain '{target_group}': {str(e)}", exc_info=True)
                domain_results[target_group] = {
                    "status": "failed",
                    "reason": str(e)
                }
            
        # Save training_dataset_summary.json
        summary_dir = os.path.join(self.base_dir, "reports")
        os.makedirs(summary_dir, exist_ok=True)
        summary_path = os.path.join(summary_dir, "training_dataset_summary.json")
        try:
            with open(summary_path, "w", encoding="utf-8") as f:
                json.dump(dataset_audit_trail, f, indent=2)
            logger.info(f"Saved training dataset summary audit report to {summary_path}")
        except Exception as e:
            logger.error(f"Failed to save training dataset summary report: {str(e)}")

        final_summary = {
            "status": "completed",
            "domains": domain_results,
            "dataset_audit": dataset_audit_trail
        }
        
        # Populate root keys with default or first completed domain to ensure backward compatibility
        first_group = "TEXT_SCAM" if "TEXT_SCAM" in domain_results else (list(domain_results.keys())[0] if domain_results else None)
        if first_group:
            final_summary.update(domain_results[first_group])
            
        return final_summary

    def _get_next_dataset_version(self, group_prefix: str) -> int:
        versions_dir = os.path.join(self.base_dir, "versions")
        if not os.path.exists(versions_dir):
            return 1
        files = [f for f in os.listdir(versions_dir) if f.startswith(f"{group_prefix}_v") and f.endswith(".json")]
        if not files:
            return 1
        nums = []
        for f in files:
            try:
                num = int(f.replace(f"{group_prefix}_v", "").replace(".json", ""))
                nums.append(num)
            except Exception:
                pass
        return max(nums) + 1 if nums else 1

    def _resolve_strategy(self, name: str) -> Optional[Any]:
        clean_name = name.lower().strip()
        if clean_name == "sklearn":
            return SklearnTrainingStrategy()
        elif clean_name == "pytorch":
            return PyTorchTrainingStrategy()
        elif clean_name == "onnx":
            return ONNXTrainingStrategy()
        return None

    def _generate_ingestion_debug_report(self, active_datasets: List[Tuple[str, str, Any]]):
        """Generates a comprehensive temporary debugging report for all discovered datasets."""
        import os
        import json
        
        debug_records = []
        
        for file_path, folder_name, manifest in active_datasets:
            try:
                dataset_name = manifest.name
                from app.services.ai.ml.dataset.inspector import DatasetInspector
                inspector = DatasetInspector(reports_dir=os.path.join(self.base_dir, "reports"))
                inspect_report = inspector.inspect_dataset(file_path, dataset_name)
                
                # Fetch first 5 raw records
                from app.services.ai.ml.dataset.factory import DatasetLoaderFactory
                loader = DatasetLoaderFactory.get_loader(file_path)
                raw_records = loader.load(file_path, manifest.text_column, manifest.label_column)
                
                text_vals = [str(r.get("raw_text") or "") for r in raw_records[:5]]
                label_vals = [str(r.get("raw_label") or "") for r in raw_records[:5]]
                
                # Sort candidate columns by score
                scores_report = inspect_report.get("scores_report", {})
                sorted_scores = sorted(
                    [(col, info.get("raw_score", 0.0)) for col, info in scores_report.items() if isinstance(info, dict)],
                    key=lambda x: x[1],
                    reverse=True
                )
                top_5 = sorted_scores[:5]
                
                # Lengths stats
                all_texts = [str(r.get("raw_text") or "") for r in raw_records if r.get("raw_text") is not None]
                lengths = [len(t) for t in all_texts]
                avg_len = sum(lengths) / len(lengths) if lengths else 0.0
                lengths_sorted = sorted(lengths)
                median_len = lengths_sorted[len(lengths_sorted) // 2] if lengths_sorted else 0.0
                
                # Uniqueness ratio
                unique_texts = len(set(all_texts))
                uniqueness_ratio = unique_texts / len(all_texts) if all_texts else 0.0
                
                # Confidence scores map
                confidence_scores_map = {}
                for col, info in scores_report.items():
                    if isinstance(info, dict):
                        confidence_scores_map[col] = info.get("raw_score", 0.0)
                
                debug_entry = {
                    "original_dataset_filename": os.path.basename(file_path),
                    "original_dataset_path": file_path,
                    "all_column_names": inspect_report.get("columns", []),
                    "inferred_text_column": inspect_report.get("text_column"),
                    "inferred_label_column": inspect_report.get("label_column"),
                    "confidence_scores_for_candidates": confidence_scores_map,
                    "top_5_ranked_candidates": [{"column": col, "score": score} for col, score in top_5],
                    "first_5_values_selected_text_column": text_vals,
                    "first_5_values_selected_label_column": label_vals,
                    "average_text_length": avg_len,
                    "median_text_length": median_len,
                    "percentage_unique_values": uniqueness_ratio * 100
                }
                debug_records.append(debug_entry)
            except Exception as e:
                logger.error(f"Failed to generate debug info for {file_path}: {str(e)}")
                
        debug_report_path = os.path.join(self.base_dir, "reports", "ingestion_debug_report.json")
        try:
            with open(debug_report_path, "w", encoding="utf-8") as f:
                json.dump(debug_records, f, indent=2)
            logger.info(f"Temporary ingestion debug report saved to {debug_report_path}")
        except Exception as e:
            logger.error(f"Failed to save temporary ingestion debug report: {str(e)}")

    def _audit_raw_file(self, file_path: str, text_col: str, label_col: str) -> Dict[str, int]:
        import os
        import csv
        import json
        
        _, ext = os.path.splitext(file_path.lower())
        original_rows = 0
        loaded_rows = 0
        malformed_rows = 0
        
        try:
            if ext == ".csv":
                from app.services.ai.ml.dataset.loaders import increase_csv_field_limit
                increase_csv_field_limit()
                with open(file_path, mode="r", encoding="utf-8-sig", errors="ignore") as f:
                    reader = csv.DictReader(f)
                    while True:
                        try:
                            row = next(reader)
                            original_rows += 1
                            if loaded_rows < 5000:
                                loaded_rows += 1
                        except StopIteration:
                            break
                        except Exception:
                            malformed_rows += 1
                            original_rows += 1
            elif ext == ".json":
                with open(file_path, mode="r", encoding="utf-8", errors="ignore") as f:
                    data = json.load(f)
                if isinstance(data, list):
                    original_rows = len(data)
                    loaded_rows = min(5000, original_rows)
            elif ext in (".arff", ".arf"):
                in_data_section = False
                with open(file_path, mode="r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("%"):
                            continue
                        if line.lower().startswith("@data"):
                            in_data_section = True
                            continue
                        if in_data_section:
                            try:
                                reader = csv.reader([line])
                                row = next(reader)
                                if len(row) >= 2:
                                    original_rows += 1
                                    if loaded_rows < 5000:
                                        loaded_rows += 1
                                else:
                                    malformed_rows += 1
                                    original_rows += 1
                            except Exception:
                                malformed_rows += 1
                                original_rows += 1
            elif ext == ".txt":
                with open(file_path, mode="r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if not line.strip():
                            continue
                        original_rows += 1
                        if loaded_rows < 5000:
                            loaded_rows += 1
            elif ext in (".xlsx", ".xls", ".parquet", ".pq"):
                import pandas as pd
                if ext in (".xlsx", ".xls"):
                    df = pd.read_excel(file_path)
                else:
                    df = pd.read_parquet(file_path)
                original_rows = len(df)
                loaded_rows = min(5000, original_rows)
        except Exception:
            pass
            
        return {
            "original_rows": original_rows,
            "loaded_rows": loaded_rows,
            "skipped_rows": malformed_rows
        }
