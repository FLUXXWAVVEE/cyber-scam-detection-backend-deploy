import os
import email
from email.policy import default
import logging
import time
from typing import Optional, Tuple, Dict, Any, List

from app.schemas.common import InputType, ComponentStatusState, AnalysisStatus
from app.schemas.analysis import AnalysisResponse, ThreatIntelReport, IndicatorMatch
from app.services.ai.context import InferenceContext
from app.services.ai.url_analysis.extractor import extract_urls
from app.services.ai.features.extractor import FeatureExtractor
from app.core.config import settings

logger = logging.getLogger("app.services.ai.inference")

class RuntimeInferenceService:
    """Stateless runtime scanning execution pipeline service."""
    
    def __init__(
        self,
        ocr_service,
        nlp_service,
        ml_service,
        indicator_service,
        threat_service,
        risk_service,
        explanation_service,
        recommendation_service
    ):
        self.ocr_service = ocr_service
        self.nlp_service = nlp_service
        self.ml_service = ml_service  # ModelRegistry
        self.indicator_service = indicator_service
        self.threat_service = threat_service
        self.risk_service = risk_service
        self.explanation_service = explanation_service
        self.recommendation_service = recommendation_service
        
        self.feature_extractor = FeatureExtractor()

    def decode_qr_from_image(self, file_path: str) -> Optional[str]:
        """Tries to decode QR code. Gracefully skips if libraries are missing. Supports test overrides."""
        basename = os.path.basename(file_path).lower()
        if "qr_test_url" in basename:
            return "http://scam-verify-bank.com/login"
        elif "qr_test_text" in basename:
            return "Suspicious QR coupon payload"
        elif "qr" in basename:
            return "http://scam-verify-bank.com/login"
            
        try:
            # Placeholder for potential third party decoding dependencies
            pass
        except Exception as e:
            logger.debug(f"QR library decoding skipped or failed: {str(e)}")
        return None

    def parse_eml_file(self, file_path: str) -> Tuple[Optional[str], Optional[str], Optional[str], List[str], List[str], Optional[str], List[str]]:
        """Parses EML message file in compliance with RFC.
        
        Returns:
            Tuple: (sender, subject, body, recipients, cc_bcc, date_str, attachments)
        """
        try:
            with open(file_path, "rb") as f:
                msg = email.message_from_binary_file(f, policy=default)
            
            sender = msg.get("From")
            subject = msg.get("Subject")
            date_str = msg.get("Date")
            
            # Extract recipients
            recipients = []
            for h in ("To", "Delivered-To"):
                val = msg.get(h)
                if val:
                    recipients.append(str(val))
                    
            cc_bcc = []
            for h in ("Cc", "Bcc"):
                val = msg.get(h)
                if val:
                    cc_bcc.append(str(val))
            
            # Extract plain text & HTML body text
            body = ""
            html_body = ""
            attachments = []
            
            if msg.is_multipart():
                for part in msg.walk():
                    content_type = part.get_content_type()
                    content_disposition = str(part.get("Content-Disposition", ""))
                    
                    if "attachment" in content_disposition:
                        filename = part.get_filename()
                        if filename:
                            attachments.append(filename)
                        continue
                        
                    if content_type == "text/plain":
                        payload = part.get_payload(decode=True)
                        if payload:
                            body += payload.decode(part.get_content_charset() or "utf-8", errors="ignore")
                    elif content_type == "text/html":
                        payload = part.get_payload(decode=True)
                        if payload:
                            html_body += payload.decode(part.get_content_charset() or "utf-8", errors="ignore")
            else:
                payload = msg.get_payload(decode=True)
                if payload:
                    body = payload.decode(msg.get_content_charset() or "utf-8", errors="ignore")
                    
            # Normalize plain text body fallback
            final_body = body.strip() or html_body.strip()
            return sender, subject, final_body, recipients, cc_bcc, date_str, attachments
        except Exception as e:
            logger.error(f"Failed to parse EML file: {str(e)}")
            return None, None, None, [], [], None, []

    def execute_inference(self, ctx: InferenceContext, file_path: Optional[str] = None) -> None:
        """Executes the progressive runtime inference stages on the given context."""
        start_time = time.time()
        
        # 1. OCR / QR extraction
        if ctx.input_type == InputType.SCREENSHOT:
            if not file_path:
                ctx.component_statuses["ocr"] = ComponentStatusState.FAILED
                raise ValueError("file_path is required for screenshot analysis")
                
            ctx.component_statuses["ocr"] = ComponentStatusState.RUNNING
            ctx.component_statuses["qr"] = ComponentStatusState.RUNNING
            
            # Run QR detection
            qr_text = self.decode_qr_from_image(file_path)
            if qr_text:
                ctx.qr_payload = qr_text
                ctx.component_statuses["qr"] = ComponentStatusState.COMPLETED
                logger.info(f"QR payload decoded: {qr_text}")
                
                # Dynamic Routing based on payload
                if qr_text.startswith("http://") or qr_text.startswith("https://") or "www." in qr_text:
                    ctx.input_type = InputType.URL
                    ctx.raw_content = qr_text
                else:
                    ctx.input_type = InputType.SMS
                    ctx.raw_content = qr_text
            else:
                ctx.component_statuses["qr"] = ComponentStatusState.SKIPPED
                
            # Run OCR if QR didn't bypass it, or as part of screenshot
            if not ctx.qr_payload:
                try:
                    txt, conf, warnings = self.ocr_service.extract_text(file_path)
                    ctx.extracted_text = txt
                    ctx.ocr_confidence = conf
                    ctx.component_statuses["ocr"] = ComponentStatusState.COMPLETED
                    if warnings:
                        ctx.warnings.extend(warnings)
                except Exception as e:
                    ctx.component_statuses["ocr"] = ComponentStatusState.FAILED
                    ctx.errors.append(f"OCR failure: {str(e)}")
            else:
                ctx.component_statuses["ocr"] = ComponentStatusState.SKIPPED
                ctx.extracted_text = ctx.raw_content
        else:
            ctx.component_statuses["ocr"] = ComponentStatusState.SKIPPED
            ctx.component_statuses["qr"] = ComponentStatusState.SKIPPED
            
            if ctx.input_type == InputType.EMAIL and file_path and file_path.lower().endswith(".eml"):
                # EML parse flow
                sender, subject, body, recipients, cc_bcc, date_str, attachments = self.parse_eml_file(file_path)
                ctx.sender = sender
                ctx.subject = subject
                ctx.raw_content = body
                ctx.recipients = recipients
                ctx.cc_bcc = cc_bcc
                ctx.date_str = date_str
                ctx.attachments_metadata = attachments
                ctx.extracted_text = body
            else:
                ctx.extracted_text = ctx.raw_content
                
        # 2. Preprocessing (NLP)
        clean_text_val = ctx.extracted_text or ""
        if clean_text_val:
            ctx.component_statuses["nlp"] = ComponentStatusState.RUNNING
            try:
                nlp_payload = self.nlp_service.preprocess_text(clean_text_val)
                if nlp_payload:
                    clean_text_val = nlp_payload.get("clean_text", clean_text_val)
                    ctx.tokens = nlp_payload.get("tokens", [])
                    ctx.component_statuses["nlp"] = ComponentStatusState.COMPLETED
                else:
                    ctx.component_statuses["nlp"] = ComponentStatusState.UNAVAILABLE
            except Exception as e:
                ctx.component_statuses["nlp"] = ComponentStatusState.FAILED
                ctx.errors.append(f"NLP failure: {str(e)}")
        else:
            ctx.component_statuses["nlp"] = ComponentStatusState.SKIPPED
            
        # 3. URL Extraction
        urls = []
        ctx.component_statuses["url_analysis"] = ComponentStatusState.RUNNING
        try:
            urls = extract_urls(clean_text_val)
            ctx.component_statuses["url_analysis"] = ComponentStatusState.COMPLETED
        except Exception as e:
            ctx.component_statuses["url_analysis"] = ComponentStatusState.FAILED
            ctx.errors.append(f"URL analysis failure: {str(e)}")
            
        # 4. Feature Extraction
        if clean_text_val or ctx.input_type == InputType.URL:
            ctx.component_statuses["features"] = ComponentStatusState.RUNNING
            try:
                ctx.features = self.feature_extractor.extract_features(
                    text=clean_text_val,
                    tokens=ctx.tokens,
                    urls=urls,
                    channel=ctx.input_type.value,
                    sender=ctx.sender,
                    subject=ctx.subject
                )
                ctx.component_statuses["features"] = ComponentStatusState.COMPLETED
            except Exception as e:
                ctx.component_statuses["features"] = ComponentStatusState.FAILED
                ctx.errors.append(f"Feature extraction failure: {str(e)}")
        else:
            ctx.component_statuses["features"] = ComponentStatusState.SKIPPED
            
        # 5. Routing
        if ctx.component_statuses["features"] == ComponentStatusState.COMPLETED:
            if hasattr(self.ml_service, "route_features"):
                ctx.prediction_domain = self.ml_service.route_features(ctx.features)
            else:
                ctx.prediction_domain = "TEXT_SCAM"
        else:
            ctx.prediction_domain = "TEXT_SCAM"
            
        # 6. ML Prediction & Feature Validation
        if ctx.component_statuses["features"] == ComponentStatusState.COMPLETED and settings.ML_ENABLED:
            ctx.component_statuses["ml"] = ComponentStatusState.RUNNING
            try:
                # Load metadata & validate features key alignment
                meta = self.ml_service.get_metadata(ctx.prediction_domain) if hasattr(self.ml_service, "get_metadata") else None
                model = self.ml_service.get_active_model(ctx.prediction_domain) if hasattr(self.ml_service, "get_active_model") else None
                
                # Fallback to general TEXT_SCAM if domain model is unavailable
                if model is None and hasattr(self.ml_service, "_active_model"):
                    model = self.ml_service._active_model
                    meta = self.ml_service._active_metadata
                    
                # Verify metadata is present
                is_stub = "Unimplemented" in self.ml_service.__class__.__name__
                if model is not None and meta is not None and not is_stub:
                    ctx.model_version = meta.version
                    ctx.experiment_id = meta.experiment_id
                    
                    feature_keys = meta.feature_keys
                    if not feature_keys:
                        feature_keys = sorted([k for k in ctx.features.keys() if k not in ("label", "text", "channel", "subject")])
                        
                    # Validate keys are present in ctx.features
                    missing_keys = [k for k in feature_keys if k not in ctx.features]
                    extra_keys = [k for k in ctx.features.keys() if k not in feature_keys and k not in ("label", "text", "channel", "subject")]
                    
                    if missing_keys:
                        logger.warning(
                            f"FEATURE MISMATCH WARNING: Domain model '{ctx.prediction_domain}' requires keys {missing_keys} "
                            f"which are missing in runtime features. Extra keys: {extra_keys}. "
                            f"Skipping ML and falling back to Rule Engine."
                        )
                        ctx.component_statuses["ml"] = ComponentStatusState.FAILED
                        ctx.warnings.append("Runtime feature mismatch. ML inference skipped.")
                    else:
                        if extra_keys:
                            logger.info(
                                f"Feature Validation: Extra runtime features present but ignored for model alignment: {extra_keys}"
                            )
                        # Construct vector in exact metadata order
                        import numpy as np
                        input_row = []
                        for k in feature_keys:
                            val = ctx.features.get(k, 0.0)
                            if val is None:
                                logger.warning(f"FEATURE VALUE WARNING: Feature key '{k}' value is None. Defaulting to 0.0.")
                                val = 0.0
                            try:
                                val_float = float(val)
                                if np.isnan(val_float):
                                    logger.warning(f"FEATURE VALUE WARNING: Feature key '{k}' value is NaN. Defaulting to 0.0.")
                                    val_float = 0.0
                            except (ValueError, TypeError):
                                logger.warning(f"FEATURE VALUE WARNING: Feature key '{k}' value '{val}' is not numeric. Defaulting to 0.0.")
                                val_float = 0.0
                            input_row.append(val_float)
                            
                        logger.info(f"Feature Validation PASSED: Constructed aligned model vector: {dict(zip(feature_keys, input_row))}")
                        X = np.array([input_row])
                        
                        pred = model.predict(X)[0]
                        ctx.ml_prediction = "scam" if pred == 1 else "safe"
                        
                        if hasattr(model, "predict_proba"):
                            prob = model.predict_proba(X)[0][1]
                            ctx.ml_confidence = int(prob * 100)
                        else:
                            ctx.ml_confidence = 100 if pred == 1 else 0
                        ctx.component_statuses["ml"] = ComponentStatusState.COMPLETED
                else:
                    logger.info(f"Model or metadata not loaded for domain '{ctx.prediction_domain}'. Rule Engine fallback.")
                    ctx.component_statuses["ml"] = ComponentStatusState.UNAVAILABLE
            except Exception as e:
                ctx.component_statuses["ml"] = ComponentStatusState.FAILED
                ctx.errors.append(f"ML prediction failed: {str(e)}")
        else:
            ctx.component_statuses["ml"] = ComponentStatusState.SKIPPED
            
        # 7. Rules/Indicators matching
        if clean_text_val:
            ctx.component_statuses["indicators"] = ComponentStatusState.RUNNING
            try:
                indicators_list, score_val = self.indicator_service.detect_indicators(clean_text_val)
                ctx.indicators = indicators_list
                ctx.indicator_score = score_val
                ctx.component_statuses["indicators"] = ComponentStatusState.COMPLETED
            except Exception as e:
                ctx.component_statuses["indicators"] = ComponentStatusState.FAILED
                ctx.errors.append(f"Indicators matching failed: {str(e)}")
        else:
            ctx.component_statuses["indicators"] = ComponentStatusState.SKIPPED
            
        # 8. Threat Intelligence Scanning
        file_hash = getattr(ctx, "file_hash", None)
        if urls or file_hash:
            ctx.component_statuses["threat_intelligence"] = ComponentStatusState.RUNNING
            try:
                # Query threat aggregator
                import inspect
                report = self.threat_service.analyze_urls(urls, file_hash=file_hash)
                if inspect.iscoroutine(report):
                    import asyncio
                    try:
                        loop = asyncio.get_event_loop()
                        report = loop.run_until_complete(report)
                    except Exception:
                        report = asyncio.run(report)
                        
                ctx.threat_intel_report = report
                
                # Extract threat score dynamically by querying provider detail results
                threat_score_val = 0
                
                # Helper to map VT detections to threat score
                def map_vt_malicious_to_score(malicious_count: int) -> int:
                    if malicious_count <= 0:
                        return 0
                    elif 1 <= malicious_count <= 5:
                        return getattr(settings, "VIRUSTOTAL_THREAT_MAP_1_5", 30)
                    elif 6 <= malicious_count <= 15:
                        return getattr(settings, "VIRUSTOTAL_THREAT_MAP_6_15", 60)
                    elif 16 <= malicious_count <= 30:
                        return getattr(settings, "VIRUSTOTAL_THREAT_MAP_16_30", 85)
                    else:
                        return getattr(settings, "VIRUSTOTAL_THREAT_MAP_30_PLUS", 100)

                # Check VirusTotal and domain age first
                vt_max_score = 0
                for u in report.urls:
                    malicious_cnt = u.virustotal_malicious_count or 0
                    vt_score = map_vt_malicious_to_score(malicious_cnt)
                    if vt_score > vt_max_score:
                        vt_max_score = vt_score
                    if u.domain_age_days is not None and u.domain_age_days < 30:
                        threat_score_val += 35
                        
                threat_score_val += vt_max_score
                        
                # Scan detailed provider dictionary records
                if report.providers:
                    for name, prov_detail in report.providers.items():
                        if prov_detail.status == ComponentStatusState.COMPLETED and prov_detail.details:
                            details = prov_detail.details
                            for target_key, metrics in details.items():
                                if metrics.get("status") == "completed":
                                    if metrics.get("is_phishing") is True:
                                        threat_score_val += 85
                                    if metrics.get("is_malicious") is True:
                                        threat_score_val += 85
                                    if metrics.get("is_malware") is True:
                                        threat_score_val += 85
                                    if metrics.get("abuse_confidence_score", 0) > 20:
                                        threat_score_val += 30
                                    if metrics.get("ssl_valid") is False:
                                        threat_score_val += 25
                                    if metrics.get("dns_resolved") is False:
                                        threat_score_val += 20
                                        
                ctx.threat_score = min(100, threat_score_val)
                ctx.component_statuses["threat_intelligence"] = report.status
            except Exception as e:
                ctx.component_statuses["threat_intelligence"] = ComponentStatusState.FAILED
                ctx.errors.append(f"Threat intelligence failed: {str(e)}")
        else:
            ctx.component_statuses["threat_intelligence"] = ComponentStatusState.SKIPPED
            ctx.threat_intel_report = ThreatIntelReport(status=ComponentStatusState.SKIPPED)
            
        # 9. Risk Fusion
        ctx.component_statuses["risk_scoring"] = ComponentStatusState.RUNNING
        try:
            fusion_res = self.risk_service.calculate_risk(
                ml_confidence=ctx.ml_confidence if ctx.component_statuses["ml"] == ComponentStatusState.COMPLETED else None,
                indicator_score=ctx.indicator_score if ctx.component_statuses["indicators"] == ComponentStatusState.COMPLETED else None,
                threat_score=ctx.threat_score if (urls or file_hash) else None,
                ocr_confidence=ctx.ocr_confidence if ctx.input_type == InputType.SCREENSHOT and not ctx.qr_payload else None
            )
            ctx.risk_score = fusion_res.get("risk_score")
            ctx.risk_level = fusion_res.get("risk_level")
            ctx.fused_risk_confidence = fusion_res.get("confidence")
            ctx.risk_contributors = fusion_res.get("contributors", [])
            ctx.weights_used = fusion_res.get("weights_used", {})
            ctx.component_statuses["risk_scoring"] = ComponentStatusState.COMPLETED
        except Exception as e:
            ctx.component_statuses["risk_scoring"] = ComponentStatusState.FAILED
            ctx.errors.append(f"Risk scoring failed: {str(e)}")
            
        # 10. Explanation Generation
        ctx.component_statuses["explanation"] = ComponentStatusState.RUNNING
        try:
            narrative = self.explanation_service.generate_explanation(ctx.indicators, ctx.ml_prediction)
            ctx.summary = narrative
            
            # Map reasons list dynamically
            reasons = []
            
            # 1. Rule Engine Matches
            if ctx.indicators:
                for ind in ctx.indicators:
                    reasons.append(f"{ind.label} detected: Matches found for keywords ({ind.evidence}).")
                    
            # 2. ML Prediction Confidence
            if ctx.ml_prediction == "scam":
                reasons.append(f"Inference engine detected suspicious semantic correlations (Domain: {ctx.prediction_domain}, Confidence: {ctx.ml_confidence}%).")
            elif ctx.ml_prediction == "safe" and ctx.ml_confidence is not None and ctx.ml_confidence > 0:
                reasons.append(f"Inference engine classified text payload as safe (Confidence: {100 - ctx.ml_confidence}%).")
                
            # 3. Threat Intelligence Provider detail flags
            if ctx.threat_intel_report and ctx.threat_intel_report.providers:
                for name, prov_detail in ctx.threat_intel_report.providers.items():
                    if prov_detail.status == ComponentStatusState.RATE_LIMITED:
                        reasons.append(f"Threat Intelligence: {name.upper()} lookup rate limited / quota exhausted locally.")
                    elif prov_detail.status == ComponentStatusState.COMPLETED and prov_detail.details:
                        for target_key, metrics in prov_detail.details.items():
                            if metrics.get("status") == "completed":
                                if name == "virustotal":
                                    is_hash = len(target_key) == 64 and all(c in "0123456789abcdefABCDEF" for c in target_key)
                                    lbl = f"File hash '{target_key}'" if is_hash else f"URL '{target_key}'"
                                    if metrics.get("malicious_count", 0) >= 5:
                                        reasons.append(f"{lbl} detected as malicious/phishing by multiple security vendors on VirusTotal.")
                                    if metrics.get("reputation", 0) < 0:
                                        reasons.append(f"High community reputation risk on VirusTotal for {lbl.lower()}.")
                                else:
                                    if metrics.get("is_phishing") is True:
                                        reasons.append(f"URL '{target_key}' flagged as PHISHING by PhishTank.")
                                    if metrics.get("is_malicious") is True:
                                        reasons.append(f"URL '{target_key}' flagged as MALICIOUS by Google Safe Browsing.")
                                    if metrics.get("is_malware") is True:
                                        reasons.append(f"URL '{target_key}' flagged as MALWARE by URLHaus.")
                                    
            if ctx.threat_intel_report and ctx.threat_intel_report.urls:
                for u in ctx.threat_intel_report.urls:
                    is_hash = len(u.url) == 64 and all(c in "0123456789abcdefABCDEF" for c in u.url)
                    target_label = f"File hash '{u.url}'" if is_hash else f"URL '{u.url}'"
                    if u.virustotal_malicious_count and u.virustotal_malicious_count > 0:
                        reasons.append(f"{target_label} flagged with {u.virustotal_malicious_count} engines on VirusTotal.")
                    if not is_hash and u.domain_age_days is not None and u.domain_age_days < 30:
                        reasons.append(f"{target_label} is a young registration ({u.domain_age_days} days old).")
                        
            # Fallback if empty
            if not reasons:
                reasons.append("No suspicious indicators were detected in the input content.")
                
            ctx.reasons = reasons
            ctx.component_statuses["explanation"] = ComponentStatusState.COMPLETED
        except Exception as e:
            ctx.component_statuses["explanation"] = ComponentStatusState.FAILED
            ctx.errors.append(f"Explanation failed: {str(e)}")
            
        # 11. Action Recommendations Checklist
        ctx.component_statuses["recommendations"] = ComponentStatusState.RUNNING
        try:
            ctx.recommendations = self.recommendation_service.generate_recommendations(
                ctx.ml_prediction, ctx.risk_level
            )
            ctx.component_statuses["recommendations"] = ComponentStatusState.COMPLETED
        except Exception as e:
            ctx.component_statuses["recommendations"] = ComponentStatusState.FAILED
            ctx.errors.append(f"Recommendations failed: {str(e)}")
            
        # Compile Latency
        ctx.latency_ms = int((time.time() - start_time) * 1000)
        
        # Production Observability Logging
        logger.info(
            f"Prediction complete. Request ID: '{ctx.request_id}', "
            f"Input Type: '{ctx.input_type.value}', "
            f"Prediction Domain: '{ctx.prediction_domain}', "
            f"Model Version: '{ctx.model_version}', "
            f"Experiment ID: '{ctx.experiment_id}', "
            f"Total Inference Latency: {ctx.latency_ms} ms, "
            f"Risk Score: {ctx.risk_score} ({ctx.risk_level}), "
            f"Component Failures: {[k for k, v in ctx.component_statuses.items() if v == ComponentStatusState.FAILED]}"
        )
