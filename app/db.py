from sqlalchemy import create_engine, event, make_url
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings

_database_url = make_url(settings.database_url)
_is_sqlite = _database_url.get_backend_name() == "sqlite"
_is_in_memory_sqlite = _is_sqlite and _database_url.database in (None, "")

connect_args = {"check_same_thread": False} if _is_sqlite else {}
_engine_options = {"connect_args": connect_args}
if _is_in_memory_sqlite:
    _engine_options["poolclass"] = StaticPool

engine = create_engine(_database_url, **_engine_options)


@event.listens_for(engine, "connect")
def enable_sqlite_foreign_keys(dbapi_connection, connection_record):
    """Without a foreign key check on each new connection

    a VaultItem with a non-existent owner_id would be
    accepted silently.
    """
    if _is_sqlite:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
