"""Pruebas de infraestructura SQL portable: Engine, Alembic, Seed y MySQL DDL."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.dialects import mysql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.schema import CreateTable

from app.core.config import load_settings
from app.core.security import verify_password
from app.db.conexion import SqlHealthChecker
from app.db.models import (
    AiProviderModel,
    AiSettingsModel,
    ModulePermissionModel,
    ProfileModel,
    RoleModel,
    UserModel,
    UserRoleModel,
)
from app.db.seed import ensure_super_admin, seed_database
from app.db.sql_engine import Base, create_sql_engine, dispose_sql_engine, session_scope
from app.main import create_app

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def _make_alembic_config(db_url: str) -> Config:
    cfg = Config(str(BACKEND_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


def test_alembic_upgrade_downgrade_upgrade_roundtrip(tmp_path):
    db_file = tmp_path / "alembic_roundtrip.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    cfg = _make_alembic_config(db_url)

    command.upgrade(cfg, "head")
    engine = create_sql_engine(db_url)
    try:
        tables = set(inspect(engine).get_table_names())
        expected = {
            "users",
            "refresh_tokens",
            "profiles",
            "roles",
            "user_roles",
            "module_permissions",
            "role_module_permissions",
            "user_module_permissions",
            "access_requests",
            "ai_providers",
            "ai_models",
            "ai_settings",
            "alembic_version",
        }
        assert expected.issubset(tables)
    finally:
        engine.dispose()

    command.downgrade(cfg, "base")
    engine = create_sql_engine(db_url)
    try:
        remaining = set(inspect(engine).get_table_names()) - {"alembic_version"}
        assert remaining == set()
    finally:
        engine.dispose()

    command.upgrade(cfg, "head")
    engine = create_sql_engine(db_url)
    try:
        assert "profiles" in set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


def test_mysql_dialect_ddl_compiles_all_12_tables_and_uses_mediumtext():
    dialect = mysql.dialect()
    compiled_ddl: dict[str, str] = {}
    assert len(Base.metadata.tables) == 20

    for table_name, table in Base.metadata.tables.items():
        ddl = str(CreateTable(table).compile(dialect=dialect))
        assert f"CREATE TABLE {table_name}" in ddl
        compiled_ddl[table_name] = ddl

    assert "MEDIUMTEXT" in compiled_ddl["profiles"].upper()
    assert "AUTO_INCREMENT" not in compiled_ddl["ai_settings"].upper()
    assert "AUTO_INCREMENT" not in compiled_ddl["drive_governance_settings"].upper()


def test_sqlite_enforces_foreign_keys_via_pragma():
    engine = create_sql_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(engine)
        with engine.connect() as conn:
            pragma = conn.execute(text("PRAGMA foreign_keys")).scalar()
            assert pragma == 1

        SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        with pytest.raises(IntegrityError):
            with session_scope(session_factory=SessionLocal) as session:
                session.add(
                    ProfileModel(
                        id=str(uuid4()),
                        full_name="Huérfano",
                        status="pending_approval",
                    )
                )
    finally:
        engine.dispose()


def test_seed_database_and_ensure_super_admin_are_idempotent(tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'seed.db').as_posix()}"
    command.upgrade(_make_alembic_config(db_url), "head")
    engine = create_sql_engine(db_url)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    try:
        with session_scope(session_factory=SessionLocal) as session:
            seed_database(session)
            seed_database(session)
            admin_id_1 = ensure_super_admin(
                session,
                email="Admin@GMIngenieros.com",
                password="SuperPassword123!",
                full_name="Admin Principal",
            )
            admin_id_2 = ensure_super_admin(
                session,
                email="admin@gmingenieros.com",
                password="SuperPassword123!",
                full_name="Admin Principal",
            )
            assert admin_id_1 == admin_id_2

            assert len(session.scalars(select(RoleModel)).all()) == 4
            assert len(session.scalars(select(ModulePermissionModel)).all()) == 10
            assert len(session.scalars(select(AiProviderModel)).all()) == 3
            assert session.get(AiSettingsModel, 1) is not None

            user = session.get(UserModel, admin_id_1)
            assert user is not None
            assert user.email == "admin@gmingenieros.com"
            assert user.password_hash is not None
            assert verify_password("SuperPassword123!", user.password_hash)

            super_role = session.scalar(select(RoleModel).where(RoleModel.name == "super_admin"))
            assert super_role is not None
            assert session.get(UserRoleModel, (admin_id_1, super_role.id)) is not None
    finally:
        engine.dispose()


def test_sql_health_checker_and_ready_endpoint(monkeypatch, tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'health.db').as_posix()}"
    monkeypatch.setenv("DB_PROVIDER", "sql")
    monkeypatch.setenv("AUTH_PROVIDER", "local")
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("JWT_SECRET_KEY", "x" * 40)
    monkeypatch.setenv("SUPABASE_URL", "")
    monkeypatch.setenv("SUPABASE_SECRET_KEY", "")
    cfg = load_settings(_env_file=None)

    try:
        app = create_app(cfg)
        with TestClient(app) as client:
            res = client.get("/health/ready")
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "ok"
        assert body["checks"]["sql_database"]["ok"] is True

        # Diagnóstico técnico explícito si el motor falla.
        import asyncio

        bad_cfg = load_settings(
            _env_file=None,
            db_provider="sql",
            auth_provider="local",
            database_url="mysql+pymysql://invalid:invalid@127.0.0.1:1/nonexistent_db?connect_timeout=1",
            jwt_secret_key="x" * 40,
            supabase_url=None,
            supabase_secret_key=None,
        )
        health = asyncio.run(SqlHealthChecker().check(bad_cfg))
        assert health.ok is False
        assert health.provider == "sql"
        assert health.checks["database"].error is not None
    finally:
        dispose_sql_engine()
