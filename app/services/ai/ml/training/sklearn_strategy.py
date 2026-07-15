import os
import time
import pickle
import logging
from typing import List, Dict, Any

logger = logging.getLogger("app.services.ai.ml.training.sklearn_strategy")

class SklearnTrainingStrategy:
    """Executes model training and comparison for multiple Scikit-Learn algorithms (Lazy loads dependencies)."""
    
    def train(
        self,
        train_features: List[Dict[str, Any]],
        val_features: List[Dict[str, Any]],
        config: Dict[str, Any]
    ) -> Dict[str, Any]:
        try:
            import numpy as np
            from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
            from sklearn.linear_model import LogisticRegression
            from sklearn.svm import LinearSVC
            from sklearn.calibration import CalibratedClassifierCV
            from sklearn.naive_bayes import GaussianNB
            from sklearn.metrics import (
                accuracy_score, precision_score, recall_score, f1_score, roc_auc_score,
                confusion_matrix, roc_curve, precision_recall_curve
            )
            import matplotlib
            matplotlib.use('Agg')
            import matplotlib.pyplot as plt
        except ImportError:
            raise ImportError(
                "Numpy, Scikit-Learn, and Matplotlib libraries are required to run SklearnTrainingStrategy. "
                "Please run: pip install numpy scikit-learn matplotlib"
            )
            
        if not train_features:
            raise ValueError("Training features list is empty. Cannot train models.")
            
        random_state = config.get("random_seed", 42)
        primary_metric = config.get("primary_metric", "f1").lower()
        candidate_algs = config.get("candidate_algorithms", ["logistic_regression", "random_forest", "linear_svm", "naive_bayes", "gradient_boosting"])
        hyperparams = config.get("hyperparameters", {})
        
        # Prepare numeric matrices
        feature_keys = []
        for k, v in train_features[0].items():
            if k in ("label", "text", "channel"):
                continue
            if isinstance(v, (int, float, bool)):
                feature_keys.append(k)
            elif isinstance(v, str):
                try:
                    float(v)
                    feature_keys.append(k)
                except ValueError:
                    continue
        
        def to_xy(records: List[Dict[str, Any]]):
            X_data = []
            y_data = []
            for r in records:
                row = [float(r.get(k, 0.0)) for k in feature_keys]
                X_data.append(row)
                label_val = 1 if r.get("label") == "scam" else 0
                y_data.append(label_val)
            return np.array(X_data), np.array(y_data)
            
        X_train, y_train = to_xy(train_features)
        X_val, y_val = to_xy(val_features)
        
        candidates = {}
        # Define classifiers maps
        for alg in candidate_algs:
            alg_clean = alg.lower().strip()
            params = hyperparams.get(alg_clean, {})
            
            if alg_clean == "random_forest":
                candidates[alg_clean] = RandomForestClassifier(
                    random_state=random_state,
                    n_estimators=params.get("n_estimators", 100),
                    max_depth=params.get("max_depth", None)
                )
            elif alg_clean == "logistic_regression":
                candidates[alg_clean] = LogisticRegression(
                    random_state=random_state,
                    max_iter=params.get("max_iter", 1000),
                    C=params.get("C", 1.0)
                )
            elif alg_clean == "linear_svm":
                base_clf = LinearSVC(
                    random_state=random_state,
                    C=params.get("C", 1.0),
                    max_iter=params.get("max_iter", 2000),
                    dual=False
                )
                # Calibrate probabilities for SVM support both base_estimator and estimator
                try:
                    candidates[alg_clean] = CalibratedClassifierCV(estimator=base_clf)
                except TypeError:
                    candidates[alg_clean] = CalibratedClassifierCV(base_estimator=base_clf)
            elif alg_clean == "gradient_boosting":
                candidates[alg_clean] = GradientBoostingClassifier(
                    random_state=random_state,
                    n_estimators=params.get("n_estimators", 100),
                    learning_rate=params.get("learning_rate", 0.1)
                )
            elif alg_clean == "naive_bayes":
                candidates[alg_clean] = GaussianNB()
            else:
                logger.warning(f"Unrecognized algorithm '{alg}' requested. Skipping.")
                
        if not candidates:
            raise ValueError("No valid training candidate algorithms resolved.")
            
        best_model_name = None
        best_model_obj = None
        best_score = -1.0
        
        comparison_results = []
        
        # Output directory for plots
        exp_id = config.get("experiment_id", "run_temp")
        models_dir = config.get("models_dir", "models")
        domain = config.get("dataset_group", "")
        if domain:
            exp_dir = os.path.join(models_dir, "experiments", domain, exp_id)
        else:
            exp_dir = os.path.join(models_dir, "experiments", exp_id)
        os.makedirs(exp_dir, exist_ok=True)
        
        for name, clf in candidates.items():
            start_time = time.time()
            logger.info(f"Training candidate algorithm '{name}'...")
            try:
                clf.fit(X_train, y_train)
                train_time = round(time.time() - start_time, 4)
                
                preds = clf.predict(X_val)
                if hasattr(clf, "predict_proba"):
                    try:
                        probs_arr = clf.predict_proba(X_val)
                        if len(probs_arr.shape) > 1 and probs_arr.shape[1] > 1:
                            probs = probs_arr[:, 1]
                        else:
                            probs = probs_arr[:, 0]
                    except Exception:
                        probs = preds
                else:
                    probs = preds
                
                import numpy as np
                unique_classes = np.unique(y_val)
                class_diversity_warning = None
                
                acc = float(accuracy_score(y_val, preds))
                prec = float(precision_score(y_val, preds, zero_division=0))
                rec = float(recall_score(y_val, preds, zero_division=0))
                f1 = float(f1_score(y_val, preds, zero_division=0))
                
                if len(unique_classes) < 2:
                    class_diversity_warning = "Warning: Validation split has single class distribution. Undefined ROC AUC."
                    auc = float('nan')
                else:
                    try:
                        auc = float(roc_auc_score(y_val, probs))
                    except Exception:
                        auc = float('nan')
                
                # Get confusion matrix
                cm = confusion_matrix(y_val, preds).tolist()
                
                model_size = len(pickle.dumps(clf))
                
                metrics = {
                    "accuracy": acc,
                    "precision": prec,
                    "recall": rec,
                    "f1": f1,
                    "roc_auc": auc,
                    "training_time_sec": train_time,
                    "model_size_bytes": model_size
                }
                if class_diversity_warning:
                    metrics["validation_warning"] = class_diversity_warning
                
                comparison_results.append({
                    "algorithm": name,
                    "metrics": metrics,
                    "confusion_matrix": cm
                })
                
                logger.info(f"Candidate '{name}' F1-Score: {f1:.4f}, ROC-AUC: {auc:.4f}")
                
                # Selection logic
                import math
                target_score = metrics.get(primary_metric, f1)
                if math.isnan(target_score):
                    target_score = 0.0
                if target_score > best_score or best_model_obj is None:
                    best_score = target_score
                    best_model_name = name
                    best_model_obj = clf
                    
                # Generate model-specific plots
                self._generate_model_plots(name, y_val, preds, probs, exp_dir)
                
            except Exception as e:
                logger.error(f"Failed to train candidate model '{name}': {str(e)}", exc_info=True)
                
        if not best_model_obj:
            raise ValueError("All candidate algorithms failed during training.")
            
        logger.info(f"Auto-selected best performing candidate: '{best_model_name}' (score: {best_score:.4f})")
        
        # Calculate feature importance for the best model
        importances = {}
        if hasattr(best_model_obj, "feature_importances_"):
            for k, val in zip(feature_keys, best_model_obj.feature_importances_):
                importances[k] = float(val)
        elif hasattr(best_model_obj, "coef_"):
            for k, val in zip(feature_keys, best_model_obj.coef_[0]):
                importances[k] = float(abs(val))
        elif hasattr(best_model_obj, "calibrated_classifiers_"):
            # For LinearSVC calibrated wrappers, average coefficients
            try:
                avg_coefs = np.mean([c.estimator.coef_[0] for c in best_model_obj.calibrated_classifiers_], axis=0)
                for k, val in zip(feature_keys, avg_coefs):
                    importances[k] = float(abs(val))
            except Exception:
                pass
                
        # Generate final aggregated curves for the best model
        if hasattr(best_model_obj, "predict_proba"):
            try:
                best_probs_arr = best_model_obj.predict_proba(X_val)
                if len(best_probs_arr.shape) > 1 and best_probs_arr.shape[1] > 1:
                    best_probs = best_probs_arr[:, 1]
                else:
                    best_probs = best_probs_arr[:, 0]
            except Exception:
                best_probs = best_model_obj.predict(X_val)
        else:
            best_probs = best_model_obj.predict(X_val)

        self._generate_model_plots("best_model", y_val, best_model_obj.predict(X_val), 
                                   best_probs, 
                                   exp_dir)
        
        return {
            "model_bytes": pickle.dumps(best_model_obj),
            "algorithm": best_model_name,
            "metrics": next(item["metrics"] for item in comparison_results if item["algorithm"] == best_model_name),
            "feature_importance": importances,
            "comparison": comparison_results,
            "feature_keys": feature_keys
        }

    def _generate_model_plots(self, name: str, y_true, y_pred, y_prob, output_dir: str):
        """Generates Confusion Matrix, ROC, and PR plots and saves them as images."""
        try:
            from sklearn.metrics import confusion_matrix, roc_curve, precision_recall_curve
            import matplotlib.pyplot as plt
            import numpy as np
            
            # 1. Confusion Matrix Plot
            cm = confusion_matrix(y_true, y_pred)
            plt.figure(figsize=(5, 4))
            plt.imshow(cm, interpolation='nearest', cmap=plt.cm.Blues)
            plt.title(f'Confusion Matrix: {name}')
            plt.colorbar()
            tick_marks = np.arange(2)
            plt.xticks(tick_marks, ['Safe', 'Scam'])
            plt.yticks(tick_marks, ['Safe', 'Scam'])
            
            # Print values inside matrix
            thresh = cm.max() / 2.
            for i, j in np.ndindex(cm.shape):
                plt.text(j, i, format(cm[i, j], 'd'),
                         horizontalalignment="center",
                         color="white" if cm[i, j] > thresh else "black")
            plt.ylabel('True Label')
            plt.xlabel('Predicted Label')
            plt.tight_layout()
            plt.savefig(os.path.join(output_dir, f"{name}_confusion_matrix.png"))
            plt.close()
            
            # 2. ROC Curve Plot
            fpr, tpr, _ = roc_curve(y_true, y_prob)
            plt.figure(figsize=(5, 4))
            plt.plot(fpr, tpr, color='darkorange', lw=2, label='ROC curve')
            plt.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--')
            plt.xlim([0.0, 1.0])
            plt.ylim([0.0, 1.05])
            plt.xlabel('False Positive Rate')
            plt.ylabel('True Positive Rate')
            plt.title(f'ROC Curve: {name}')
            plt.legend(loc="lower right")
            plt.tight_layout()
            plt.savefig(os.path.join(output_dir, f"{name}_roc_curve.png"))
            plt.close()
            
            # 3. Precision-Recall Curve Plot
            precision, recall, _ = precision_recall_curve(y_true, y_prob)
            plt.figure(figsize=(5, 4))
            plt.plot(recall, precision, color='green', lw=2, label='PR curve')
            plt.xlabel('Recall')
            plt.ylabel('Precision')
            plt.title(f'Precision-Recall Curve: {name}')
            plt.legend(loc="lower left")
            plt.tight_layout()
            plt.savefig(os.path.join(output_dir, f"{name}_precision_recall_curve.png"))
            plt.close()
            
        except Exception as e:
            logger.error(f"Failed to generate plots for {name}: {str(e)}")
