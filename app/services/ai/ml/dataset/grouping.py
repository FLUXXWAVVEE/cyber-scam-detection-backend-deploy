import logging
from typing import List, Dict, Any, Tuple
from app.services.ai.ml.dataset.manifest import DatasetManifest

logger = logging.getLogger("app.services.ai.ml.dataset.grouping")

VALID_GROUPS = {"TEXT_SCAM", "URL_PHISHING", "FINANCIAL_FRAUD", "QR_SCAM", "NETWORK_INTRUSION"}

GROUP_MAPPING = {
    "TEXT_SCAM": "TEXT_SCAM",
    "SMS_SPAM": "TEXT_SCAM",
    "EMAIL_PHISHING": "TEXT_SCAM",
    "PHISHING_SMS": "TEXT_SCAM",
    "BANKING_SCAMS": "TEXT_SCAM",
    "BANKING_SCAM": "TEXT_SCAM",
    "GOVERNMENT_SCAMS": "TEXT_SCAM",
    "INVESTMENT_SCAMS": "TEXT_SCAM",
    "TECHNICAL_SUPPORT_SCAMS": "TEXT_SCAM",
    "WHATSAPP_SCAMS": "TEXT_SCAM",
    "WHATSAPP_SCAM": "TEXT_SCAM",
    "GENERAL_TEXT": "TEXT_SCAM",
    
    "URL_PHISHING": "URL_PHISHING",
    "WEBSITE_PHISHING": "URL_PHISHING",
    "PHISHING_WEBSITES": "URL_PHISHING",
    
    "FINANCIAL_FRAUD": "FINANCIAL_FRAUD",
    "TABULAR_FRAUD": "FINANCIAL_FRAUD",
    
    "QR_SCAMS": "QR_SCAM",
    "QR_SCAM": "QR_SCAM",
    
    "NETWORK_INTRUSION": "NETWORK_INTRUSION"
}

class DatasetGroupManager:
    """Classifies datasets by primary semantic prediction target groups (TEXT_SCAM, URL_PHISHING, etc.)."""
    
    def group_datasets(
        self,
        discovered_datasets: List[Tuple[str, str, DatasetManifest]]
    ) -> Dict[str, List[Tuple[str, str, DatasetManifest]]]:
        """Groups discovered datasets by their mapped primary prediction group type."""
        groups: Dict[str, List[Tuple[str, str, DatasetManifest]]] = {}
        
        for file_path, folder_name, manifest in discovered_datasets:
            raw_type = manifest.dataset_type.upper()
            mapped_group = GROUP_MAPPING.get(raw_type, raw_type)
            
            if mapped_group not in groups:
                groups[mapped_group] = []
            groups[mapped_group].append((file_path, folder_name, manifest))
            logger.info(f"Classified dataset '{manifest.name}' ({raw_type}) into group '{mapped_group}'")
                
        return groups

    def verify_group_compatibility(self, group_name: str, manifests: List[DatasetManifest]) -> bool:
        """Verifies that all manifests map to the same primary prediction group_name."""
        for manifest in manifests:
            raw_type = manifest.dataset_type.upper()
            mapped_group = GROUP_MAPPING.get(raw_type, raw_type)
            if mapped_group != group_name.upper():
                logger.error(
                    f"Compatibility Check Failed: Dataset '{manifest.name}' type '{raw_type}' "
                    f"maps to group '{mapped_group}', not '{group_name}'."
                )
                return False
        return True
