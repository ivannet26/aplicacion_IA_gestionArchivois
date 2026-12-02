# GM Ingenieros API — Backend (FastAPI + Supabase)

Backend oficial de la aplicación de escritorio **GM Ingenieros y Consultores** y del asistente **Jackeline**.

---

## Requisitos

- **Python** 3.11+
- Proyecto de **Supabase** activo (URL HTTP del proyecto y clave secreta `sb_secret_...`).

---

## Instalación y configuración local

1. **Entrar a la carpeta del backend:**
   ```powershell
   cd backend
   ```

2. **Crear y activar el entorno virtual (si aún no existe):**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. **Instalar dependencias:**
   ```powershell
   # Producción
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt

   # Desarrollo y pruebas
   .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
   ```

4. **Configurar variables de entorno:**
   Copia la plantilla `.env.example` a `.env` y completa tus credenciales:
   ```powershell
   Copy-Item .env.example .env
   ```
   Variables principales en `backend/.env`:
   - `SUPABASE_URL`: URL base HTTP de tu proyecto (`https://<project-ref>.supabase.co`), **sin** `/rest/v1` ni cadena PostgreSQL.
   - `SUPABASE_SECRET_KEY`: Clave secreta (`sb_secret_...`), exclusiva del backend. **Nunca** debe enviarse al frontend ni subirse a Git.
   - `SUPABASE_PUBLISHABLE_KEY`: Clave publicable (`sb_publishable_...`), opcional en backend.
   - `CORS_ORIGINS`: Orígenes permitidos separados por comas (por defecto `http://localhost:5173,http://127.0.0.1:5173`).

---

## Ejecución del servidor en desarrollo

Desde la carpeta `backend/`:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### Endpoints base y verificación

| Endpoint | Método | Descripción |
|---|---|---|
| `/` | `GET` | Mensaje de estado general de la API |
| `/health` | `GET` | **Liveness check**: confirma que el proceso FastAPI responde |
| `/health/ready` | `GET` | **Readiness check**: verifica conectividad real con Supabase (`auth`, `database`, `secret_key`) |
| `/docs` | `GET` | Documentación interactiva OpenAPI (deshabilitada cuando `APP_ENV=production`) |

---

## Ejecución de pruebas

Las pruebas unitarias usan mocks y un entorno aislado (`APP_ENV=test`), por lo que no requieren conexión a internet ni tocan la base de datos real:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Estructura del proyecto

```text
backend/
├── app/
│   ├── main.py                 # Punto de entrada y factory create_app()
│   ├── core/
│   │   ├── config.py           # Settings centralizados (pydantic-settings)
│   │   ├── exceptions.py       # Excepciones de negocio y respuestas de error uniformes
│   │   ├── logging.py          # Logging estructurado con filtro redactor de secretos
│   │   └── middleware.py       # X-Request-ID y registro de acceso HTTP
│   ├── db/
│   │   └── conexion.py         # Cliente Supabase singleton y chequeo de salud
│   ├── integrations/           # Adaptadores externos (Google Drive, Gemini, AutoCAD)
│   └── modules/
│       ├── health/             # Endpoints /health y /health/ready
│       ├── auth/               # Autenticación y validación JWT (Fase 2)
│       └── users/              # Gestión de perfiles y usuarios (Fases 2-4)
├── tests/                      # Suite de pruebas con pytest
├── .env.example                # Plantilla de variables sin secretos
├── requirements.txt            # Dependencias de ejecución
├── requirements-dev.txt        # Dependencias de desarrollo y testing
└── pytest.ini                  # Configuración de pytest
```
