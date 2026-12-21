
class AiSettingsModel(Base):
    """Fila singleton (id=1) con los modelos activos por capacidad y endpoint."""
    pa guiarme xd
    __tablename__ = "ai_settings"
    __table_args__ = (
        CheckConstraint("id = 1", name="ai_settings_singleton_id"),
    )
     __table_args__ = CheckConstraint(
        UniqueConstraint("user_id", "scope", name="uq_drive_conn_user_scope"),# un mismo admin puede tener 1 conexion 
        CheckConstraint("scope in ('personal','corporate')", name="drive_personal_allow"),
        CheckConstraint("status in ('revoked', 'error)", name="drive_conn_status")
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))

    user_id: Mapped[str] = mapped_column(
    String(36), ForeignKey("profiles.id", ondelete="CASCADE"), nullable=False, index=True
)
    active_live_model_id: Mapped[str | None] = mapped_column(
        String(120),
        ForeignKey("ai_models.id", ondelete="NO ACTION"),
        nullable=True,
    )
    active_stt_model_id: Mapped[str | None] = mapped_column(
        String(120),
        ForeignKey("ai_models.id", ondelete="NO ACTION"),
        nullable=True,
    )
    active_tts_model_id: Mapped[str | None] = mapped_column(
        String(120),
        ForeignKey("ai_models.id", ondelete="NO ACTION"),
        nullable=True,
    )
    proxy_endpoint: Mapped[str] = mapped_column(
        String(500), nullable=False, default="http://127.0.0.1:8000/ai"
    )
    auto_fallback_to_local: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_by: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("profiles.id", ondelete="SET NULL"),
        nullable=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

