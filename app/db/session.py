import logging
from typing import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from app.core.config import settings

logger = logging.getLogger("app.db.session")

# Get connection URL
db_url = settings.DATABASE_URL

# Strict Fallback Guard
if not db_url:
    if settings.is_production:
        raise RuntimeError("Configuration Error: DATABASE_URL environment setting is missing in production.")
    if not settings.ALLOW_SQLITE_DEV_FALLBACK:
        raise RuntimeError("Database Connection Error: Local SQLite fallback is disabled, and no database target is configured.")
        
    logger.warning("DATABASE_URL is not configured. Falling back to local development SQLite database.")
    db_url = "sqlite:///./temp_dev_db.sqlite"

# Set up connection pool settings conservatively for serverless/Neon targets
engine_kwargs = {}
if db_url.startswith("postgresql") or "+psycopg" in db_url:
    engine_kwargs = {
        "pool_size": 2,          # Conservative pooling for Serverless Neon
        "max_overflow": 5,
        "pool_recycle": 1800,    # Recycle connections after 30 minutes
        "pool_pre_ping": True    # Test connection liveness before querying
    }
else:
    # SQLite-specific connection arguments
    engine_kwargs = {
        "connect_args": {"check_same_thread": False}
    }

engine = create_engine(db_url, **engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def get_db() -> Generator[Session, None, None]:
    """Dependency provider yielding request-scoped database sessions.
    
    Ensures rollback on failure and explicit closure cleanup.
    """
    db = SessionLocal()
    try:
        yield db
    except Exception as e:
        db.rollback()
        logger.error(f"Database transaction error: {str(e)}")
        raise e
    finally:
        db.close()
