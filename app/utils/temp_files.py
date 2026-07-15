import contextlib
import os
import uuid
import shutil
from typing import Generator
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger("app.utils.temp_files")

@contextlib.contextmanager
def managed_temp_file(file_content: bytes, suffix: str = ".tmp") -> Generator[str, None, None]:
    """Saves file content to a unique temporary file path and cleans it up upon completion."""
    # Ensure temporary directory exists
    os.makedirs(settings.TEMP_UPLOAD_DIR, exist_ok=True)
    
    # Generate UUID safe filename
    temp_filename = f"{uuid.uuid4()}{suffix}"
    temp_filepath = os.path.join(settings.TEMP_UPLOAD_DIR, temp_filename)
    
    logger.info(f"Writing upload to safe temporary file: {temp_filepath}")
    
    try:
        with open(temp_filepath, "wb") as f:
            f.write(file_content)
        
        yield temp_filepath
        
    finally:
        # Guarantee cleanup on exit
        if os.path.exists(temp_filepath):
            try:
                os.remove(temp_filepath)
                logger.info(f"Cleaned up temporary upload file: {temp_filepath}")
            except Exception as e:
                logger.error(f"Failed to delete temporary file {temp_filepath}: {str(e)}")
