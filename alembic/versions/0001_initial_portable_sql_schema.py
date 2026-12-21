"""Esquema SQL portable inicial (12 tablas para MySQL, SQLite, MSSQL y PostgreSQL).

Revision ID: 0001_initial_portable_sql_schema
Revises:
Create Date: 2026-12-14 10:45:00

"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import mysql

# revision identifiers, used by Alembic.
revision: str = "0001_initial_portable_sql_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=True),
        sa.Column("auth_provider", sa.String(length=32), nullable=False),
        sa.Column("external_subject", sa.String(length=255), nullable=True),
        sa.Column("is_email_verified", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_users"),
        sa.UniqueConstraint("external_subject", name="uq_users_external_subject"),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    op.create_table(
        "refresh_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_refresh_tokens_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_refresh_tokens"),
        sa.UniqueConstraint("token_hash", name="uq_refresh_tokens_token_hash"),
    )
    op.create_index("ix_refresh_tokens_user_id", "refresh_tokens", ["user_id"], unique=False)

    op.create_table(
        "profiles",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("full_name", sa.String(length=200), nullable=False),
        sa.Column(
            "avatar_url",
            sa.Text().with_variant(mysql.MEDIUMTEXT(), "mysql"),
            nullable=True,
        ),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("approved_by", sa.String(length=36), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status in ('pending_approval', 'active', 'rejected', 'suspended')",
            name="ck_profiles_profile_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["approved_by"],
            ["profiles.id"],
            name="fk_profiles_approved_by_profiles",
            ondelete="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["id"],
            ["users.id"],
            name="fk_profiles_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_profiles"),
    )
    op.create_index("ix_profiles_created_at", "profiles", ["created_at"], unique=False)
    op.create_index(
        "ix_profiles_status_created_at",
        "profiles",
        ["status", "created_at"],
        unique=False,
    )

    op.create_table(
        "roles",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_roles"),
        sa.UniqueConstraint("name", name="uq_roles_name"),
    )

    op.create_table(
        "module_permissions",
        sa.Column("module_key", sa.String(length=64), nullable=False),
        sa.Column("label", sa.String(length=120), nullable=False),
        sa.PrimaryKeyConstraint("module_key", name="pk_module_permissions"),
    )

    op.create_table(
        "user_roles",
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("role_id", sa.String(length=36), nullable=False),
        sa.Column("assigned_by", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["assigned_by"],
            ["profiles.id"],
            name="fk_user_roles_assigned_by_profiles",
            ondelete="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["role_id"],
            ["roles.id"],
            name="fk_user_roles_role_id_roles",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["profiles.id"],
            name="fk_user_roles_user_id_profiles",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("user_id", "role_id", name="pk_user_roles"),
    )

    op.create_table(
        "role_module_permissions",
        sa.Column("role_id", sa.String(length=36), nullable=False),
        sa.Column("module_key", sa.String(length=64), nullable=False),
        sa.Column("assigned_by", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["assigned_by"],
            ["profiles.id"],
            name="fk_role_module_permissions_assigned_by_profiles",
            ondelete="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["module_key"],
            ["module_permissions.module_key"],
            name="fk_role_module_permissions_module_key_module_permissions",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["role_id"],
            ["roles.id"],
            name="fk_role_module_permissions_role_id_roles",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("role_id", "module_key", name="pk_role_module_permissions"),
    )

    op.create_table(
        "user_module_permissions",
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("module_key", sa.String(length=64), nullable=False),
        sa.Column("granted", sa.Boolean(), nullable=False),
        sa.Column("assigned_by", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["assigned_by"],
            ["profiles.id"],
            name="fk_user_module_permissions_assigned_by_profiles",
            ondelete="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["module_key"],
            ["module_permissions.module_key"],
            name="fk_user_module_permissions_module_key_module_permissions",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["profiles.id"],
            name="fk_user_module_permissions_user_id_profiles",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("user_id", "module_key", name="pk_user_module_permissions"),
    )

    op.create_table(
        "access_requests",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("reviewed_by", sa.String(length=36), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("rejection_reason", sa.String(length=500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status in ('pending', 'approved', 'rejected')",
            name="ck_access_requests_access_request_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by"],
            ["profiles.id"],
            name="fk_access_requests_reviewed_by_profiles",
            ondelete="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["profiles.id"],
            name="fk_access_requests_user_id_profiles",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_access_requests"),
    )
    op.create_index(
        "ix_access_requests_status_reviewed_at",
        "access_requests",
        ["status", "reviewed_at"],
        unique=False,
    )
    op.create_index("ix_access_requests_user_id", "access_requests", ["user_id"], unique=False)

    op.create_table(
        "ai_providers",
        sa.Column("provider_key", sa.String(length=32), nullable=False),
        sa.Column("display_name", sa.String(length=100), nullable=False),
        sa.Column("api_key_secret", sa.Text(), nullable=True),
        sa.Column("verification_status", sa.String(length=32), nullable=False),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_by", sa.String(length=36), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "provider_key in ('gemini', 'openai', 'anthropic')",
            name="ck_ai_providers_ai_provider_key_valid",
        ),
        sa.CheckConstraint(
            "verification_status in ('unverified', 'valid', 'invalid', 'quota_exceeded')",
            name="ck_ai_providers_ai_provider_verification_valid",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by"],
            ["profiles.id"],
            name="fk_ai_providers_updated_by_profiles",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("provider_key", name="pk_ai_providers"),
    )

    op.create_table(
        "ai_models",
        sa.Column("id", sa.String(length=120), nullable=False),
        sa.Column("provider_key", sa.String(length=32), nullable=False),
        sa.Column("model_id", sa.String(length=150), nullable=False),
        sa.Column("display_name", sa.String(length=150), nullable=False),
        sa.Column("context_window_label", sa.String(length=120), nullable=False),
        sa.Column("supports_vision", sa.Boolean(), nullable=False),
        sa.Column("enabled_for_users", sa.Boolean(), nullable=False),
        sa.Column("capability", sa.String(length=16), nullable=False),
        sa.Column("supports_tools", sa.Boolean(), nullable=False),
        sa.Column("is_deprecated", sa.Boolean(), nullable=False),
        sa.Column("sort_order", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "capability in ('llm', 'live', 'stt', 'tts')",
            name="ck_ai_models_ai_model_capability_valid",
        ),
        sa.ForeignKeyConstraint(
            ["provider_key"],
            ["ai_providers.provider_key"],
            name="fk_ai_models_provider_key_ai_providers",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ai_models"),
        sa.UniqueConstraint("provider_key", "model_id", name="uq_ai_models_provider_model_id"),
    )
    op.create_index(
        "ix_ai_models_capability_enabled",
        "ai_models",
        ["capability", "enabled_for_users", "sort_order"],
        unique=False,
    )
    op.create_index(
        "ix_ai_models_provider_sort",
        "ai_models",
        ["provider_key", "sort_order"],
        unique=False,
    )

    op.create_table(
        "ai_settings",
        sa.Column("id", sa.SmallInteger(), autoincrement=False, nullable=False),
        sa.Column("active_model_id", sa.String(length=120), nullable=True),
        sa.Column("active_live_model_id", sa.String(length=120), nullable=True),
        sa.Column("active_stt_model_id", sa.String(length=120), nullable=True),
        sa.Column("active_tts_model_id", sa.String(length=120), nullable=True),
        sa.Column("proxy_endpoint", sa.String(length=500), nullable=False),
        sa.Column("auto_fallback_to_local", sa.Boolean(), nullable=False),
        sa.Column("updated_by", sa.String(length=36), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_ai_settings_ai_settings_singleton_id"),
        sa.ForeignKeyConstraint(
            ["active_live_model_id"],
            ["ai_models.id"],
            name="fk_ai_settings_active_live_model_id_ai_models",
            ondelete="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["active_model_id"],
            ["ai_models.id"],
            name="fk_ai_settings_active_model_id_ai_models",
            ondelete="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["active_stt_model_id"],
            ["ai_models.id"],
            name="fk_ai_settings_active_stt_model_id_ai_models",
            ondelete="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["active_tts_model_id"],
            ["ai_models.id"],
            name="fk_ai_settings_active_tts_model_id_ai_models",
            ondelete="NO ACTION",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by"],
            ["profiles.id"],
            name="fk_ai_settings_updated_by_profiles",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ai_settings"),
    )


def downgrade() -> None:
    op.drop_table("ai_settings")
    op.drop_index("ix_ai_models_provider_sort", table_name="ai_models")
    op.drop_index("ix_ai_models_capability_enabled", table_name="ai_models")
    op.drop_table("ai_models")
    op.drop_table("ai_providers")
    op.drop_index("ix_access_requests_user_id", table_name="access_requests")
    op.drop_index("ix_access_requests_status_reviewed_at", table_name="access_requests")
    op.drop_table("access_requests")
    op.drop_table("user_module_permissions")
    op.drop_table("role_module_permissions")
    op.drop_table("user_roles")
    op.drop_table("module_permissions")
    op.drop_table("roles")
    op.drop_index("ix_profiles_status_created_at", table_name="profiles")
    op.drop_index("ix_profiles_created_at", table_name="profiles")
    op.drop_table("profiles")
    op.drop_index("ix_refresh_tokens_user_id", table_name="refresh_tokens")
    op.drop_table("refresh_tokens")
    op.drop_index("ix_users_email", table_name="users")
    op.drop_table("users")
