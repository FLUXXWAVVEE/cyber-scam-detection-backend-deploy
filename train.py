import sys
import os
import json
import logging
from typing import Dict, Any

# Ensure path imports app files properly
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from app.services.ai.ml.training.runner import TrainingRunner

# Configure logger
logging.basicConfig(
    level=logging.ERROR,  # Minimize console logging noise to make CLI cleaner
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)

def load_local_config() -> Dict[str, Any]:
    config_path = "training_config.json"
    defaults = {
        "dataset_group": "TEXT_SCAM",
        "train_split": 0.70,
        "val_split": 0.15,
        "test_split": 0.15,
        "random_seed": 42,
        "threshold": 0.5,
        "training_strategy": "sklearn"  # Run sklearn strategy by default
    }
    
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                user_config = json.load(f)
                defaults.update(user_config)
        except Exception:
            pass
            
    return defaults

def main():
    print("\n=======================================================")
    print("  CYBER SCAM DETECTION MACHINE LEARNING PIPELINE")
    print("=======================================================\n")
    
    config = load_local_config()
    target_group = config.get("dataset_group", "TEXT_SCAM").upper()
    
    print("[1/10] Initializing directory layouts...")
    runner = TrainingRunner()
    runner.discovery.ensure_directories_exist()
    
    print("[2/10] Ingesting ZIP archives in datasets/raw/ recursively...")
    # ZIP processing is handled inside runner discovery. Just print step context.
    
    print("[3/10] Auto-discovering dataset data files & manifests...")
    # Discover datasets will run ZIP checks and load/repair manifests.
    discovered = runner.discovery.discover_datasets()
    if not discovered:
        print("\nERROR: No dataset files discovered inside datasets/raw/ directories.")
        sys.exit(1)
        
    print(f"       Found {len(discovered)} active raw dataset file(s).")
    
    print("[4/10] Automatic metadata inspection & manifest validation...")
    print("[5/10] Standardizing and cleaning raw datasets...")
    print("[6/10] Classifying and grouping datasets by semantic prediction domains...")
    print("[7/10] Merging and generating dataset versions per group...")
    print("[8/10] Shuffling, splitting datasets, and running data leakage checks...")
    print("[9/10] Building and caching feature store representations...")
    print(f"[10/10] Executing training strategy '{config.get('training_strategy')}' for all active domains...")
    
    try:
        results = runner.run_pipeline(config)
        status = results.get("status")
        
        if status == "completed":
            print("\n=======================================================")
            print("SUCCESS: ML PIPELINE RUN COMPLETED SUCCESSFULLY")
            print("=======================================================")
            
            # Print TRAINING DATASET SUMMARY
            audit = results.get("dataset_audit", {})
            if audit:
                print("\n====================================================")
                print("TRAINING DATASET SUMMARY")
                print("====================================================")
                
                # Group audit items by target domain
                audit_by_domain = {}
                for item in audit.values():
                    dom = item.get("assigned_prediction_domain", "UNKNOWN")
                    if dom not in audit_by_domain:
                        audit_by_domain[dom] = []
                    audit_by_domain[dom].append(item)
                    
                for dom_name, items in audit_by_domain.items():
                    print(f"\nPrediction Domain: {dom_name}")
                    
                    for item in items:
                        name = item.get('dataset_file_name')
                        orig = str(item.get('original_row_count', 0))
                        loaded = item.get('rows_successfully_loaded', 0)
                        skipped = str(item.get('malformed_skipped_rows', 0))
                        dups = str(item.get('duplicate_rows_removed', 0))
                        final_val = str(item.get('final_rows_contributed_to_training', 0))
                        reason = item.get('final_contribution_reason', 'Used successfully')
                        
                        loaded_str = str(loaded)
                        if item.get('original_row_count', 0) > 5000 and loaded >= 5000:
                            loaded_str += " (Loader Cap)"
                            
                        print(f"\n{name}")
                        
                        def pad_label(lbl: str, val_str: str) -> str:
                            dot_len = 30 - len(lbl)
                            dots_str = "." * max(2, dot_len)
                            return f"  {lbl} {dots_str} {val_str}"
                            
                        print(pad_label("Original Rows", orig))
                        print(pad_label("Rows Loaded", loaded_str))
                        print(pad_label("Malformed Rows", skipped))
                        print(pad_label("Duplicates Removed", dups))
                        print(pad_label("Final Training Samples", final_val))
                        print(pad_label("Reason", reason))
                        print("-" * 52)
                print("====================================================\n")

            domains = results.get("domains", {})
            for domain_name, dom_info in domains.items():
                print(f"\n--- Prediction Domain: {domain_name} ---")
                if dom_info.get("status") == "failed":
                    print(f"  Status:                Failed")
                    print(f"  Reason:                {dom_info.get('reason')}")
                    continue
                    
                print(f"  Experiment Run ID:     {dom_info.get('experiment_id')}")
                print(f"  Dataset Version:       {dom_info.get('dataset_version')}")
                print(f"  Recommended Model:     {dom_info.get('best_algorithm')}")
                print("  Validation Metrics:")
                metrics = dom_info.get("metrics", {})
                print(f"    Accuracy:  {metrics.get('accuracy', 0.0):.4f}")
                print(f"    Precision: {metrics.get('precision', 0.0):.4f}")
                print(f"    Recall:    {metrics.get('recall', 0.0):.4f}")
                print(f"    F1 Score:  {metrics.get('f1', 0.0):.4f}")
                import math
                auc_val = metrics.get('roc_auc', 0.0)
                if math.isnan(auc_val):
                    print("    ROC AUC:   Undefined")
                else:
                    print(f"    ROC AUC:   {auc_val:.4f}")
                if "validation_warning" in metrics:
                    print(f"    NOTICE:    {metrics.get('validation_warning')}")
                
            print("\n=======================================================")
            print("Note: Best models saved under experiment runs successfully.")
            print("      Promotion to production remains under developer control in models/registry.json.")
            print("=======================================================\n")
            sys.exit(0)
        else:
            print(f"\nPipeline finished with status: {status}\n")
            sys.exit(1)
            
    except Exception as e:
        print(f"\nPipeline failed with critical training execution error: {str(e)}\n")
        sys.exit(1)

if __name__ == "__main__":
    main()
