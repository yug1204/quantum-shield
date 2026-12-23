"""Tests for deployment configuration: Postgres URL normalization and CORS env parsing."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app.config import Settings  # noqa: E402


def test_database_url_normalization():
    s_old = Settings(database_url="postgres://u:p@h:5432/db")
    assert s_old.database_url == "postgresql+psycopg2://u:p@h:5432/db"

    s_pg = Settings(database_url="postgresql://u:p@h:5432/db")
    assert s_pg.database_url == "postgresql+psycopg2://u:p@h:5432/db"

    s_driver = Settings(database_url="postgresql+psycopg2://u:p@h:5432/db")
    assert s_driver.database_url == "postgresql+psycopg2://u:p@h:5432/db"

    s_sqlite = Settings(database_url="sqlite:///./quantum_shield.db")
    assert s_sqlite.database_url == "sqlite:///./quantum_shield.db"


def test_cors_origins_parsing():
    s = Settings(cors_origins="https://a.com, https://b.com , ")
    origins = [o.strip() for o in s.cors_origins.split(",") if o.strip()]
    assert origins == ["https://a.com", "https://b.com"]
