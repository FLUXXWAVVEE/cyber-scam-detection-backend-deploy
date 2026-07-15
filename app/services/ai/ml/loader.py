import logging
import pickle
from typing import Any
from app.services.interfaces.model_loader import ModelLoaderInterface

logger = logging.getLogger("app.services.ai.ml.loader")

class SklearnModelLoader(ModelLoaderInterface):
    """Loads Scikit-Learn models serialized using pickle format."""
    
    def load_model(self, model_path: str) -> Any:
        logger.info(f"SklearnModelLoader loading model from {model_path}")
        with open(model_path, "rb") as f:
            return pickle.load(f)

class PyTorchModelLoader(ModelLoaderInterface):
    """Placeholder loader template for PyTorch state dict files."""
    
    def load_model(self, model_path: str) -> Any:
        logger.info(f"PyTorchModelLoader attempting load from {model_path}")
        # import torch
        # return torch.load(model_path)
        raise NotImplementedError("PyTorch loader is not configured.")

class ONNXModelLoader(ModelLoaderInterface):
    """Placeholder loader template for ONNX runtime model files."""
    
    def load_model(self, model_path: str) -> Any:
        logger.info(f"ONNXModelLoader attempting load from {model_path}")
        # import onnxruntime as ort
        # return ort.InferenceSession(model_path)
        raise NotImplementedError("ONNX loader is not configured.")
