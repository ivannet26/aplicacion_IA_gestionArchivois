from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from app.core.config import ConfigError, Environment, load_settings
from tests.conftest import TEST_SECRET


def _load(monkeypatch, **env: str | None):
    for key, value in env.items():
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    return load_settings(_env_file=None)


def test_loads_valid_configuration(settings):
    assert settings.app_env is Environment.TEST
    assert settings.supabase_url == "https://test-project.supabase.co"
    assert settings.cors_origins == ["http://localhost:5173"]


def test_missing_required_variables_produce_clear_error(monkeypatch):
    with pytest.raises(ConfigError) as exc:
        _load(monkeypatch, SUPABASE_URL=None, SUPABASE_SECRET_KEY=None)
    message = str(exc.value)
    assert "SUPABASE_URL: variable obligatoria no definida" in message
    assert "SUPABASE_SECRET_KEY: variable obligatoria no definida" in message
    assert ".env.example" in message


def test_rejects_rest_path_in_url(monkeypatch):
    with pytest.raises(ConfigError, match="solo la URL base"):
        _load(monkeypatch, SUPABASE_URL="https://abc.supabase.co/rest/v1/")


def test_rejects_postgres_connection_string(monkeypatch):
    with pytest.raises(ConfigError, match="no la cadena de conexión PostgreSQL"):
        _load(monkeypatch, SUPABASE_URL="postgresql://user:pass@db.abc.supabase.co:5432/postgres")


def test_rejects_plain_http_for_remote_hosts(monkeypatch):
    with pytest.raises(ConfigError, match="https"):
        _load(monkeypatch, SUPABASE_URL="http://abc.supabase.co")


def test_allows_http_for_local_supabase(monkeypatch):
    settings = _load(monkeypatch, SUPABASE_URL="http://127.0.0.1:54321/")
    assert settings.supabase_url == "http://127.0.0.1:54321"


def test_trailing_slash_is_normalized(monkeypatch):
    settings = _load(monkeypatch, SUPABASE_URL="https://abc.supabase.co/")
    assert settings.supabase_url == "https://abc.supabase.co"


def test_rejects_publishable_key_as_secret(monkeypatch):
    with pytest.raises(ConfigError, match="clave publicable"):
        _load(monkeypatch, SUPABASE_SECRET_KEY="sb_publishable_abcdefghijk")


def test_rejects_secret_key_in_publishable_slot(monkeypatch):
    with pytest.raises(ConfigError, match="clave SECRETA"):
        _load(monkeypatch, SUPABASE_PUBLISHABLE_KEY="sb_secret_abcdefghijk")


def test_accepts_legacy_supabase_key_alias(monkeypatch):
    settings = _load(monkeypatch, SUPABASE_SECRET_KEY=None, SUPABASE_KEY=TEST_SECRET)
    assert settings.supabase_secret_key.get_secret_value() == TEST_SECRET


def test_cors_origins_are_split_and_wildcard_rejected(monkeypatch):
    settings = _load(monkeypatch, CORS_ORIGINS="http://a.test/, http://b.test")
    assert settings.cors_origins == ["http://a.test", "http://b.test"]
    with pytest.raises(ConfigError, match="no admite"):
        _load(monkeypatch, CORS_ORIGINS="*")


def test_invalid_log_level(monkeypatch):
    with pytest.raises(ConfigError, match="LOG_LEVEL"):
        _load(monkeypatch, LOG_LEVEL="verbose")


def test_secret_never_appears_in_errors_repr_or_summary(monkeypatch, settings):
    assert TEST_SECRET not in repr(settings)
    assert TEST_SECRET not in str(settings.public_summary())
    with pytest.raises(ConfigError) as exc:
        _load(monkeypatch, SUPABASE_URL="ftp://bad", SUPABASE_SECRET_KEY=TEST_SECRET + "x")
    assert TEST_SECRET not in str(exc.value)
    assert exc.value.__cause__ is None

# test para el encrypt
def test_accepts_valid_ai_encryption_key_and_keeps_it_secret(monkeypatch):
    key = Fernet.generate_key().decode()
    settings = _load(monkeypatch, AI_SECRETS_ENCRYPTION_KEY = key)
    assert settings.ai_secrets_encryption_key is not None
    assert settings.ai_secrets_encryption_key.get_secret_value() == key
    assert key in settings.secret_values()
    assert key not in repr(settings)
    assert key not in str(settings.public_summary())

def test_rejects_invalid_ai_encryption_key(monkeypatch):
    with pytest.raises(ConfigError, match='AI_SECRETS_ENCRYPTION_KEY'):
        _load(monkeypatch, AI_SECRETS_ENCRYPTION_KEY = 'clave-invalida')


def test_loads_sql_provider_without_supabase_credentials(monkeypatch):
    db_url = "mysql+pymysql://user:topsecret@127.0.0.1:3306/gm_db?charset=utf8mb4"
    settings = _load(
        monkeypatch,
        DB_PROVIDER="sql",
        AUTH_PROVIDER="oidc",
        DATABASE_URL=db_url,
        SUPABASE_URL=None,
        SUPABASE_SECRET_KEY=None,
    )
    assert settings.db_provider == "sql"
    assert settings.supabase_url is None
    assert settings.supabase_secret_key is None
    assert "topsecret" not in repr(settings)
    assert "topsecret" not in str(settings.public_summary())
    assert settings.public_summary()["database_url_set"] is True
    assert db_url in settings.secret_values()


def test_sql_provider_requires_valid_database_url(monkeypatch):
    with pytest.raises(ConfigError, match="DATABASE_URL"):
        _load(
            monkeypatch,
            DB_PROVIDER="sql",
            AUTH_PROVIDER="oidc",
            DATABASE_URL=None,
            SUPABASE_URL=None,
            SUPABASE_SECRET_KEY=None,
        )

    with pytest.raises(ConfigError, match="DATABASE_URL"):
        _load(
            monkeypatch,
            DB_PROVIDER="sql",
            AUTH_PROVIDER="oidc",
            DATABASE_URL="mongodb://localhost/gm",
            SUPABASE_URL=None,
            SUPABASE_SECRET_KEY=None,
        )



