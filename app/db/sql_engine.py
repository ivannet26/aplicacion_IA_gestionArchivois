"""Motor SQLAlchemy 2.0, pool de conexiones y sesiones transaccionales."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import threading
from typing import Any

from sqlalchemy import Engine, MetaData, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings, get_settings
from app.core.exceptions import ServiceUnavailableError

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Clase base declarativa con convenciones deterministas de nombres SQL."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def create_sql_engine(
    database_url: str,
    *,
    echo: bool = False,
    pool_size: int = 5,
    max_overflow: int = 10,
) -> Engine:
    """Construye un Engine SQLAlchemy 2.0 portable (SQLite, MySQL, MSSQL, PostgreSQL)."""
    cleaned_url = database_url.strip()
    if cleaned_url.lower().startswith("sqlite"):
        kwargs: dict[str, Any] = {
            "echo": echo,
            "future": True,
            "connect_args": {"check_same_thread": False},
        }
        if ":memory:" in cleaned_url:
            kwargs["poolclass"] = StaticPool
        engine = create_engine(cleaned_url, **kwargs)

        @event.listens_for(engine, "connect")
        def _enable_sqlite_foreign_keys(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        return engine

    return create_engine(
        cleaned_url,
        echo=echo,
        future=True,
        pool_pre_ping=True,
        pool_recycle=1800,
        pool_size=pool_size,
        max_overflow=max_overflow,
    )


_engine_lock = threading.Lock()
_cached_url: str | None = None
_cached_engine: Engine | None = None
_cached_session_factory: sessionmaker[Session] | None = None


def get_sql_engine(settings: Settings | None = None) -> Engine:
    """Devuelve el Engine cacheado para la DATABASE_URL activa (singleton perezoso)."""
    global _cached_url, _cached_engine, _cached_session_factory
    cfg = settings or get_settings()
    if cfg.database_url is None or not cfg.database_url.get_secret_value().strip():
        raise ServiceUnavailableError(
            "Falta DATABASE_URL en la configuración del backend para conectarse a SQL.",
            code="database_not_configured",
        )
    target_url = cfg.database_url.get_secret_value().strip()

    with _engine_lock:
        if _cached_engine is None or _cached_url != target_url:
            if _cached_engine is not None:
                _cached_engine.dispose()
            _cached_engine = create_sql_engine(
                target_url,
                echo=cfg.sql_echo,
                pool_size=cfg.sql_pool_size,
                max_overflow=cfg.sql_max_overflow,
            )
            _cached_session_factory = sessionmaker(
                bind=_cached_engine,
                autoflush=False,
                expire_on_commit=False,
            )
            _cached_url = target_url
        return _cached_engine


def get_session_factory(settings: Settings | None = None) -> sessionmaker[Session]:
    """Devuelve la fábrica de sesiones enlazada al Engine activo."""
    get_sql_engine(settings)
    with _engine_lock:
        assert _cached_session_factory is not None
        return _cached_session_factory


def dispose_sql_engine() -> None:
    """Cierra el pool de conexiones y limpia el Engine cacheado."""
    global _cached_url, _cached_engine, _cached_session_factory
    with _engine_lock:
        if _cached_engine is not None:
            _cached_engine.dispose()
        _cached_engine = None
        _cached_session_factory = None
        _cached_url = None


@contextmanager
def session_scope(
    settings: Settings | None = None,
    *,
    session_factory: sessionmaker[Session] | None = None,
) -> Iterator[Session]:
    """Abre una sesión SQLAlchemy transaccional con commit o rollback automático."""
    factory = session_factory or get_session_factory(settings)
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()

