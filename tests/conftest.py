"""Configuración común de pruebas.

Las variables se fijan ANTES de importar la aplicación para que las pruebas nunca
usen el `.env` real ni contacten Supabase.
"""

from __future__ import annotations
# el from __future modifica la manera como python lee el resto del archivo por si acaso, osea que si colocas 
# cualquier importacion antes, se rompe todo.
from cryptography.fernet import Fernet
import os

TEST_SECRET = "sb_secret_TEST_ONLY_0123456789abcdef"


"""ENV de prueba, pa los tests"""
TEST_ENV = {
    "APP_ENV": "test",
    "LOG_LEVEL": "WARNING",
    "CORS_ORIGINS": "http://localhost:5173",
    "SUPABASE_URL": "https://test-project.supabase.co",
    "SUPABASE_SECRET_KEY": TEST_SECRET,
    "SUPABASE_PUBLISHABLE_KEY": "sb_publishable_TEST_ONLY",
    "SUPABASE_CHECK_ON_STARTUP": "false",
    "AI_SECRETS_ENCRYPTION_KEY": Fernet.generate_key().decode()
}
os.environ.update(TEST_ENV)
os.environ.pop("SUPABASE_KEY", None)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.config import Settings, get_settings, load_settings  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture(autouse=True)
def _clear_settings_cache():
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def settings() -> Settings:
    return load_settings(_env_file=None)


@pytest.fixture
def app(settings):
    return create_app(settings)


@pytest.fixture
def client(app):
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client

def pytest_report_teststatus(report: pytest.TestReport):
    """ esto personaliza la etiqueda de salida de cada test , para que aparezca TEST SUCCES
        , se ve mejor creo yo
    """
    if report.when == "call" and report.passed: 
        return "passed", " - ", "TEST SUCCESS"  
    return None


