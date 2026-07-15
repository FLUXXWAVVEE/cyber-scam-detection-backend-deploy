import os
import json
import pytest
from app.services.ai.ml.dataset.leakage import DataLeakageDetector

def test_two_stage_duplicate_matching():
    detector = DataLeakageDetector()
    
    # 1. Same Subject + Same Body -> VERY_HIGH
    r1 = {
        "record_id": "r1",
        "text": "Please login to verify your bank credentials immediately.",
        "label": "spam",
        "complete_original_row": {
            "subject": "Urgent Bank Notice",
            "sender": "alerts@bank.com"
        }
    }
    r2 = {
        "record_id": "r2",
        "text": "Please login to verify your bank credentials immediately.",
        "label": "spam",
        "complete_original_row": {
            "subject": "Urgent Bank Notice",
            "sender": "support@bank.com"
        }
    }
    assert detector._evaluate_duplicate_confidence(r1, r2, 30, 5) == "VERY_HIGH"
    
    # 2. Same Body + Different Subject -> MEDIUM
    r3 = {
        "record_id": "r3",
        "text": "Please login to verify your bank credentials immediately.",
        "label": "spam",
        "complete_original_row": {
            "subject": "Completely Different Subject",
            "sender": "alerts@bank.com"
        }
    }
    assert detector._evaluate_duplicate_confidence(r1, r3, 30, 5) == "MEDIUM"
    
    # 3. Same Subject + Different Body -> LOW
    r4 = {
        "record_id": "r4",
        "text": "Completely different text content here for testing purposes.",
        "label": "spam",
        "complete_original_row": {
            "subject": "Urgent Bank Notice",
            "sender": "alerts@bank.com"
        }
    }
    assert detector._evaluate_duplicate_confidence(r1, r4, 30, 5) == "LOW"
    
    # 4. Same Body + Different Sender -> HIGH
    # (no subjects or same/empty subjects)
    r5 = {
        "record_id": "r5",
        "text": "Please login to verify your bank credentials immediately.",
        "label": "spam",
        "complete_original_row": {
            "sender": "alerts@bank.com"
        }
    }
    r6 = {
        "record_id": "r6",
        "text": "Please login to verify your bank credentials immediately.",
        "label": "spam",
        "complete_original_row": {
            "sender": "support@bank.com"
        }
    }
    assert detector._evaluate_duplicate_confidence(r5, r6, 30, 5) == "HIGH"
    
    # 5. Very short body -> VERY_LOW
    r7 = {
        "record_id": "r7",
        "text": "hi",
        "label": "spam",
        "complete_original_row": {}
    }
    r8 = {
        "record_id": "r8",
        "text": "hi",
        "label": "ham",
        "complete_original_row": {}
    }
    assert detector._evaluate_duplicate_confidence(r7, r8, 30, 5) == "VERY_LOW"

def test_identical_subjects_different_bodies_do_not_generate_candidates(tmp_path):
    detector = DataLeakageDetector()
    
    # Two emails with same subject but different bodies
    records = [
        {
            "record_id": "r1",
            "text": "Click here to win a free lottery prize now.",
            "label": "spam",
            "complete_original_row": {
                "subject": "Notification"
            }
        },
        {
            "record_id": "r2",
            "text": "Your monthly banking statement is ready for review.",
            "label": "ham",
            "complete_original_row": {
                "subject": "Notification"
            }
        }
    ]
    
    final, report = detector.prevent_leakage_and_deduplicate(
        records,
        reports_dir=str(tmp_path)
    )
    
    # Since they have completely different bodies and subjects alone do not generate candidates,
    # they should NOT generate any candidate pair, and so both should remain untouched.
    assert len(final) == 2
    assert os.path.exists(os.path.join(tmp_path, "detailed_leakage_report.json")) is False

def test_medium_duplicates_preserved_and_reported_for_manual_inspection(tmp_path):
    detector = DataLeakageDetector()
    
    # Same body, different subject (MEDIUM confidence) with conflicting labels
    records = [
        {
            "record_id": "r1",
            "text": "Please login to verify your bank credentials immediately.",
            "label": "spam",
            "complete_original_row": {
                "subject": "Security Notice"
            }
        },
        {
            "record_id": "r2",
            "text": "Please login to verify your bank credentials immediately.",
            "label": "ham",
            "complete_original_row": {
                "subject": "Account Statement"
            }
        }
    ]
    
    # Should NOT block training (no ValueError), and should NOT deduplicate (preserve both)
    final, report = detector.prevent_leakage_and_deduplicate(
        records,
        reports_dir=str(tmp_path)
    )
    
    assert len(final) == 2
    
    # detailed_leakage_report.json should contain the MEDIUM conflict in manual_inspection_candidates
    report_file = os.path.join(tmp_path, "detailed_leakage_report.json")
    assert os.path.exists(report_file)
    with open(report_file, "r") as f:
        data = json.load(f)
        
    assert len(data["manual_inspection_candidates"]) == 1
    assert data["manual_inspection_candidates"][0]["confidence_class"] == "MEDIUM"

def test_high_confidence_duplicates_blocking_and_deduplication(tmp_path):
    detector = DataLeakageDetector()
    
    # Same body, different sender (HIGH confidence) with same labels -> should deduplicate
    records_same_label = [
        {
            "record_id": "r1",
            "text": "Please login to verify your bank credentials immediately.",
            "label": "spam",
            "complete_original_row": {
                "sender": "sender1@phish.com"
            }
        },
        {
            "record_id": "r2",
            "text": "Please login to verify your bank credentials immediately.",
            "label": "spam",
            "complete_original_row": {
                "sender": "sender2@phish.com"
            }
        }
    ]
    
    final_dedup, _ = detector.prevent_leakage_and_deduplicate(
        records_same_label,
        reports_dir=str(tmp_path)
    )
    assert len(final_dedup) == 1  # Deduplicated!
    
    # Same body, different sender (HIGH confidence) with different labels -> should block training
    records_diff_label = [
        {
            "record_id": "r1",
            "text": "Please login to verify your bank credentials immediately.",
            "label": "spam",
            "complete_original_row": {
                "sender": "sender1@phish.com"
            }
        },
        {
            "record_id": "r2",
            "text": "Please login to verify your bank credentials immediately.",
            "label": "ham",
            "complete_original_row": {
                "sender": "sender2@phish.com"
            }
        }
    ]
    
    with pytest.raises(ValueError):
        detector.prevent_leakage_and_deduplicate(
            records_diff_label,
            reports_dir=str(tmp_path)
        )
