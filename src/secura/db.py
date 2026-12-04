from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    pass


_database_url_file = os.getenv("SECURA_DATABASE_URL_FILE")
if _database_url_file:
    DATABASE_URL = Path(_database_url_file).read_text(encoding="utf-8").strip()
else:
    DATABASE_URL = os.getenv(
        "SECURA_DATABASE_URL",
        "postgresql+psycopg://secura:secura-local-only@127.0.0.1:55432/secura_demo",
    )
if not DATABASE_URL:
    raise RuntimeError("Secura database URL is empty.")
engine = create_engine(DATABASE_URL, pool_pre_ping=True, future=True)
SessionLocal = sessionmaker(engine, expire_on_commit=False, class_=Session)


def get_session() -> Generator[Session, None, None]:
    with SessionLocal() as session:
        yield session
