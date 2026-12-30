import os
import secrets

_LOCAL_SECRET = secrets.token_hex(32)
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"


def get_db_path() -> Path:
    raw = os.environ.get("DASHBOARD_DB_PATH")
    if raw and raw.strip():
        return Path(raw.strip()).expanduser().resolve()
    return BASE_DIR / "dashboard.db"


def get_secret_key() -> str:
    return os.environ.get("DASHBOARD_SECRET", "").strip() or _LOCAL_SECRET


def is_scheduler_enabled() -> bool:
    return os.environ.get("DIGEST_SCHEDULER_ENABLED", "0").strip() == "1"


def get_digest_poll_seconds() -> int:
    try:
        return max(5, int(os.environ.get("DIGEST_POLL_SECONDS", "60")))
    except ValueError:
        return 60
