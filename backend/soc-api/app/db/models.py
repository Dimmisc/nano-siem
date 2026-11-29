import uuid
from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.db.base import Base


class Event(Base):
    __tablename__ = "events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ts = Column(DateTime(timezone=True), nullable=False, index=True)
    source = Column(String(32), nullable=False, index=True)
    host = Column(String(64), nullable=False, default="target")
    src_ip = Column(String(45), nullable=False, index=True)
    raw = Column(Text, nullable=False)
    dedup_key = Column(String(64), unique=True, nullable=False)

    method = Column(String(16), nullable=True)
    path = Column(Text, nullable=True)
    query = Column(Text, nullable=True)
    status = Column(Integer, nullable=True, index=True)
    bytes = Column(Integer, nullable=True, default=0)
    user_agent = Column(Text, nullable=True)
    referer = Column(Text, nullable=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now())

    alerts = relationship("Alert", secondary="alert_events", back_populates="events")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    rule_id = Column(String(64), nullable=False, index=True)
    severity = Column(String(16), nullable=False, index=True)
    src_ip = Column(String(45), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    count = Column(Integer, default=1)
    status = Column(String(16), default="new", index=True)
    first_seen = Column(DateTime(timezone=True), server_default=func.now())
    last_seen = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    events = relationship("Event", secondary="alert_events", back_populates="alerts")


class AlertEvent(Base):
    __tablename__ = "alert_events"

    alert_id = Column(UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True)
    event_id = Column(UUID(as_uuid=True), ForeignKey("events.id", ondelete="CASCADE"), primary_key=True)
