import random
from typing import List, Dict, Any, Tuple

def split_dataset(
    records: List[Dict[str, Any]],
    train_ratio: float = 0.7,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    seed: int = 42
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Splits dataset records deterministically into train, validation, and test segments."""
    # Ensure ratios sum to 1.0
    total = train_ratio + val_ratio + test_ratio
    r_train = train_ratio / total
    r_val = val_ratio / total
    
    # Shuffle a copy using the seed to ensure reproducibility
    shuffled = list(records)
    random.seed(seed)
    random.shuffle(shuffled)
    
    n = len(shuffled)
    n_train = int(n * r_train)
    n_val = int(n * r_val)
    
    train = shuffled[:n_train]
    val = shuffled[n_train:n_train + n_val]
    test = shuffled[n_train + n_val:]
    
    return train, val, test
