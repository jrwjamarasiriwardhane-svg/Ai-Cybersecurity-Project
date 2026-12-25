import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

raw_db_path = os.getenv("SENTINELAI_DB_PATH", "./data/sentinelai.db")
db_path_obj = Path(raw_db_path)
if not db_path_obj.is_absolute():
    db_path_obj = (BASE_DIR / db_path_obj).resolve()

DB_PATH = str(db_path_obj)
API_KEY = os.getenv("SENTINELAI_API_KEY", "change-this-local-lab-key")
INGEST_API_KEY = os.getenv("SENTINELAI_INGEST_API_KEY", "change-this-ingest-key")

# JWT settings for user/analyst authentication
JWT_SECRET = os.getenv("SENTINELAI_JWT_SECRET", "sentinelai-dev-jwt-secret-change-in-prod")
JWT_EXPIRY_MINUTES = int(os.getenv("SENTINELAI_JWT_EXPIRY_MINUTES", "120"))

# Default local demo analyst credentials (override via env in real deployments)
DEFAULT_ADMIN_USER = os.getenv("SENTINELAI_ADMIN_USER", "admin")
DEFAULT_ADMIN_PASSWORD = os.getenv("SENTINELAI_ADMIN_PASSWORD", "SentinelAdmin!2026")
DEFAULT_ANALYST_USER = os.getenv("SENTINELAI_ANALYST_USER", "analyst")
DEFAULT_ANALYST_PASSWORD = os.getenv("SENTINELAI_ANALYST_PASSWORD", "SentinelAnalyst!2026")

# Rate limiting (requests per 60s window)
RATE_LIMIT_PER_MINUTE = int(os.getenv("SENTINELAI_RATE_LIMIT_PER_MIN", "120"))
AI_RATE_LIMIT_PER_MINUTE = int(os.getenv("SENTINELAI_AI_RATE_LIMIT_PER_MIN", "30"))

# CORS settings for local frontend development
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "SENTINELAI_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:3000"
    ).split(",")
    if origin.strip()
]

# Optional LLM configuration (falls back to built-in local AI reasoning engine when unset)
LLM_API_KEY = os.getenv("SENTINELAI_LLM_API_KEY", "").strip()
LLM_BASE_URL = os.getenv("SENTINELAI_LLM_BASE_URL", "https://api.openai.com/v1").strip()
LLM_MODEL = os.getenv("SENTINELAI_LLM_MODEL", "gpt-4o-mini").strip()
