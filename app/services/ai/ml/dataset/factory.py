import os
from app.services.ai.ml.dataset.interfaces import DatasetLoaderInterface
from app.services.ai.ml.dataset.loaders import (
    CSVLoader, JSONLoader, ARFFLoader, TXTLoader, ExcelLoader, ParquetLoader
)

class DatasetLoaderFactory:
    """Factory creating and resolving format-specific dataset loaders."""
    
    @staticmethod
    def get_loader(file_path: str) -> DatasetLoaderInterface:
        """Resolves file extension to the corresponding dataset loader.
        
        Raises ValueError if extension is unsupported.
        """
        _, ext = os.path.splitext(file_path.lower())
        
        if ext == ".csv":
            return CSVLoader()
        elif ext == ".json":
            return JSONLoader()
        elif ext in (".arff", ".arf"):
            return ARFFLoader()
        elif ext == ".txt":
            return TXTLoader()
        elif ext in (".xlsx", ".xls"):
            return ExcelLoader()
        elif ext in (".parquet", ".pq"):
            return ParquetLoader()
        else:
            raise ValueError(f"Unsupported dataset format extension: '{ext}'")
