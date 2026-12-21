"""Inicialización idempotente de catálogos base y usuario super_admin."""

from __future__ import annotations

import argparse
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.db.models import (
    AiProviderModel,
    AiSettingsModel,
    ModulePermissionModel,
    ProfileModel,
    RoleModel,
    RoleModulePermissionModel,
    UserModel,
    UserRoleModel,
    utc_now,
)
from app.db.sql_engine import session_scope
from app.modules.auth.permissions import DASHBOARD_MODULES

DEFAULT_ROLE_NAMES: tuple[str, ...] = ("super_admin", "admin", "engineer", "viewer")

MODULE_LABELS: dict[str, str] = {
    "inicio": "Inicio",
    "proyectos": "Mis proyectos",
    "documentos": "Documentos",
    "workspace": "Workspace local",
    "solicitudes": "Solicitudes de acceso",
    "asistente": "Capri",
    "herramientas": "Herramientas",
    "historial": "Historial y auditoría",
    "configuracion": "Configuración",
    "perfil": "Perfil personal",
}

DEFAULT_AI_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("gemini", "Google Gemini"),
    ("openai", "OpenAI"),
    ("anthropic", "Anthropic Claude"),
)

_RESTRICTED_BASELINE_MODULES = {"solicitudes", "historial"}


def seed_database(session: Session) -> None:
    """Inserta catálogos iniciales de roles, módulos, permisos y IA sin duplicar filas."""
    roles_by_name: dict[str, RoleModel] = {}
    for role_name in DEFAULT_ROLE_NAMES:
        role = session.scalar(select(RoleModel).where(RoleModel.name == role_name))
        if role is None:
            role = RoleModel(id=str(uuid4()), name=role_name)
            session.add(role)
        roles_by_name[role_name] = role
    session.flush()

    for module_key in DASHBOARD_MODULES:
        label = MODULE_LABELS.get(module_key, module_key.capitalize())
        existing_mod = session.get(ModulePermissionModel, module_key)
        if existing_mod is None:
            session.add(ModulePermissionModel(module_key=module_key, label=label))
        elif existing_mod.label != label:
            existing_mod.label = label
    session.flush()

    existing_role_modules = {
        (row.role_id, row.module_key)
        for row in session.scalars(select(RoleModulePermissionModel)).all()
    }
    for role_name, role in roles_by_name.items():
        for module_key in DASHBOARD_MODULES:
            if role_name != "super_admin" and module_key in _RESTRICTED_BASELINE_MODULES:
                continue
            pair = (role.id, module_key)
            if pair not in existing_role_modules:
                session.add(
                    RoleModulePermissionModel(
                        role_id=role.id,
                        module_key=module_key,
                        assigned_by=None,
                    )
                )
                existing_role_modules.add(pair)

    for provider_key, display_name in DEFAULT_AI_PROVIDERS:
        existing_provider = session.get(AiProviderModel, provider_key)
        if existing_provider is None:
            session.add(
                AiProviderModel(
                    provider_key=provider_key,
                    display_name=display_name,
                    verification_status="unverified",
                )
            )
    session.flush()

    existing_settings = session.get(AiSettingsModel, 1)
    if existing_settings is None:
        session.add(
            AiSettingsModel(
                id=1,
                active_model_id=None,
                active_live_model_id=None,
                active_stt_model_id=None,
                active_tts_model_id=None,
                proxy_endpoint="http://127.0.0.1:8000/ai",
                auto_fallback_to_local=True,
            )
        )
    session.flush()


def ensure_super_admin(
    session: Session,
    *,
    email: str,
    password: str,
    full_name: str = "Administrador GM",
) -> str:
    """Crea o promueve de forma idempotente la cuenta inicial super_admin activa."""
    seed_database(session)
    normalized_email = email.strip().lower()
    if not normalized_email or "@" not in normalized_email:
        raise ValueError("El correo de super_admin no es válido.")
    if len(password) < 8:
        raise ValueError("La contraseña del super_admin debe tener al menos 8 caracteres.")

    now = utc_now()
    user = session.scalar(select(UserModel).where(UserModel.email == normalized_email))
    if user is None:
        user_id = str(uuid4())
        user = UserModel(
            id=user_id,
            email=normalized_email,
            password_hash=hash_password(password),
            auth_provider="local",
            is_email_verified=True,
            created_at=now,
            updated_at=now,
        )
        session.add(user)
        session.flush()
    else:
        user_id = user.id
        user.password_hash = hash_password(password)
        user.auth_provider = "local"
        user.is_email_verified = True
        user.updated_at = now

    profile = session.get(ProfileModel, user_id)
    if profile is None:
        profile = ProfileModel(
            id=user_id,
            full_name=full_name.strip() or "Administrador GM",
            status="active",
            approved_by=None,
            approved_at=now,
            created_at=now,
            updated_at=now,
        )
        session.add(profile)
    else:
        profile.full_name = full_name.strip() or profile.full_name
        profile.status = "active"
        if profile.approved_at is None:
            profile.approved_at = now
        profile.updated_at = now
    session.flush()

    super_admin_role = session.scalar(select(RoleModel).where(RoleModel.name == "super_admin"))
    assert super_admin_role is not None
    existing_link = session.get(UserRoleModel, (user_id, super_admin_role.id))
    if existing_link is None:
        session.add(
            UserRoleModel(
                user_id=user_id,
                role_id=super_admin_role.id,
                assigned_by=None,
            )
        )
    session.flush()
    return user_id


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Siembra catálogos base de GM Ingenieros y opcionalmente crea el usuario super_admin."
    )
    parser.add_argument("--admin-email", help="Correo electrónico del usuario super_admin.")
    parser.add_argument("--admin-password", help="Contraseña inicial del super_admin (>= 8 caracteres).")
    parser.add_argument(
        "--admin-name",
        default="Administrador GM",
        help="Nombre completo del super_admin.",
    )
    return parser


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()
    with session_scope() as session:
        seed_database(session)
        if args.admin_email and args.admin_password:
            user_id = ensure_super_admin(
                session,
                email=args.admin_email,
                password=args.admin_password,
                full_name=args.admin_name,
            )
            print(f"Catálogos sembrados y super_admin listo: {args.admin_email} ({user_id})")
        else:
            print("Catálogos base sembrados correctamente.")


if __name__ == "__main__":
    main()
