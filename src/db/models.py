from datetime import datetime
from sqlalchemy import String, Integer, Boolean, DateTime, JSON, Text, func
from sqlalchemy.orm import Mapped, mapped_column, DeclarativeBase


class Base(DeclarativeBase): pass


class RuleModel(Base):
    __tablename__ = "rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    type: Mapped[str] = mapped_column(String(64), index=True)
    pattern: Mapped[str] = mapped_column(Text)
    mask_strategy: Mapped[str] = mapped_column(String(32))
    mask_config: Mapped[dict] = mapped_column(JSON, default=dict)
    priority: Mapped[int] = mapped_column(Integer, default=100)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    validators: Mapped[list | None] = mapped_column(JSON, nullable=True, default=None)
    validator_mode: Mapped[str] = mapped_column(String(8), default="all")
    context_required: Mapped[list | None] = mapped_column(JSON, nullable=True, default=None)
    context_forbidden: Mapped[list | None] = mapped_column(JSON, nullable=True, default=None)
    context_window: Mapped[int] = mapped_column(Integer, default=50)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AnonymizeRecord(Base):
    __tablename__ = "anonymize_records"
    id: Mapped[int] = mapped_column(primary_key=True)
    request_id: Mapped[str] = mapped_column(String(64), index=True)
    original_len: Mapped[int]
    anonymized_len: Mapped[int]
    detections_count: Mapped[int]
    detections_by_type: Mapped[dict] = mapped_column(JSON, default=dict)
    processing_ms: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AsyncTask(Base):
    __tablename__ = "async_tasks"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())