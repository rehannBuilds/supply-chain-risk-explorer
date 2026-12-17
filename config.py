import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = os.environ.get("DATABASE_PATH", str(BASE_DIR / "scre.db"))
OSV_URL = "https://api.osv.dev/v1/querybatch"
MAX_CONTENT_LENGTH = 1024 * 1024
REQUEST_TIMEOUT = 12
