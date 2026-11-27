from pathlib import Path
import logging
import os

logger = logging.getLogger("nids-config")

APP_DIR = Path(__file__).resolve().parent
BACKEND_DIR = APP_DIR.parent
MODEL_DIR = BACKEND_DIR / "models"
MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MB
MAX_ROWS = 300_000
ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "https://frontend-ivory-seven-50.vercel.app",
]
DATABASE_PATH = BACKEND_DIR / "data" / "nids.sqlite3"

_DEFAULT_ADMIN_KEY = "dev-admin-change-this"
ADMIN_API_KEY = os.getenv("NIDS_ADMIN_API_KEY", _DEFAULT_ADMIN_KEY)

if ADMIN_API_KEY == _DEFAULT_ADMIN_KEY:
    logger.warning(
        "SECURITY: NIDS_ADMIN_API_KEY is using the insecure default value. "
        "Set a strong secret via the NIDS_ADMIN_API_KEY environment variable "
        "before exposing this API outside localhost."
    )
