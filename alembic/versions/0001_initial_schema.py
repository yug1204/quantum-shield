"""Initial Quantum Shield schema (Phases 1-6).

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-11
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    from backend.app import models  # noqa: F401
    from backend.app.db import Base

    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    from backend.app import models  # noqa: F401
    from backend.app.db import Base

    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)
