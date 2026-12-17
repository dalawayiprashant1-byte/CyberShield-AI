from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Configure isolated test environment before importing app
os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{(BACKEND_DIR / 'test_cybershield.db').as_posix()}"
os.environ["UPLOAD_DIR"] = str(BACKEND_DIR / "storage" / "test_uploads")
os.environ["REPORT_DIR"] = str(BACKEND_DIR / "storage" / "test_reports")
os.environ["ALLOW_ACTIVE_URL_FETCH"] = "false"
os.environ["ALLOW_LIVE_ADVISORY_FETCH"] = "false"
os.environ["RATE_LIMIT_PER_MINUTE"] = "500"
os.environ["SCAN_RATE_LIMIT_PER_MINUTE"] = "200"
os.environ["AUTH_RATE_LIMIT_PER_MINUTE"] = "100"
os.environ["ADMIN_BOOTSTRAP_EMAIL"] = "admin@cybershield.example.com"
os.environ["ADMIN_BOOTSTRAP_PASSWORD"] = "AdminPass123!"

from app.core.config import get_settings  # noqa: E402
from app.core.security import rate_limiter  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    db_file = BACKEND_DIR / "test_cybershield.db"
    if db_file.exists():
        db_file.unlink()
    get_settings.cache_clear()
    app = create_app()
    with TestClient(app) as tc:
        yield tc
    if db_file.exists():
        try:
            db_file.unlink()
        except OSError:
            pass


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    rate_limiter.reset()
    yield
