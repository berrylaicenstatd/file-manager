"""Block until Alembic has applied the schema.

The API container runs migrations before it serves /health. The worker also
waits here so a fresh Compose start cannot exit before those tables exist.
"""

from __future__ import annotations

import sys
import time

from sqlalchemy import create_engine, text

from app.config import get_settings


def migrations_ready() -> bool:
    engine = create_engine(get_settings().database_url)
    try:
        with engine.connect() as connection:
            row = connection.execute(text("SELECT version_num FROM alembic_version")).first()
        return bool(row and row[0])
    except Exception:
        return False
    finally:
        engine.dispose()


def main() -> None:
    for _ in range(60):
        if migrations_ready():
            return
        time.sleep(2)
    print("database migrations did not finish", file=sys.stderr)
    raise SystemExit(1)


if __name__ == "__main__":
    main()
