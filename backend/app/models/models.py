"""ORM-модели таблиц PostgreSQL для хранения событий и алертов."""

import uuid

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.db.base import Base


class Event(Base):
    """Модель нормализованного события безопасности в таблице events.

    Attributes:
        id (UUID): Уникальный идентификатор события.
        ts (datetime): Временная метка события из исходного лога.
        source (str): Источник лога
            (nginx_access, nginx_error, ssh_auth).
        event_type (str): Классифицированный тип события
            для правил детектора.
        host (str): Имя хоста, с которого получен лог.
        src_ip (str | None): IP-адрес источника события
            (если присутствует в логе).
        src_port (int | None): Исходный TCP-порт клиента
            (актуально для SSH).
        username (str | None): Имя пользователя
            (SSH или HTTP Basic Auth).
        auth_method (str | None): Способ аутентификации SSH
            (password, publickey и т.д.).
        message (str | None): Текст ошибки (nginx_error) или детали
            события SSH.
        raw (str): Исходная необработанная строка лога.
        dedup_key (str): Уникальный хеш для предотвращения дубликатов.
        method (str | None): HTTP-метод запроса.
        path (str | None): Путь HTTP-запроса.
        query (str | None): Строка параметров HTTP-запроса.
        status (int | None): Код ответа HTTP.
        bytes (int | None): Объём переданных данных в байтах.
        user_agent (str | None): Заголовок User-Agent клиента.
        referer (str | None): Заголовок Referer клиента.
        created_at (datetime): Время сохранения записи в БД.
        alerts (list[Alert]): Связанные с событием алерты.
    """

    __tablename__ = "events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ts = Column(DateTime(timezone=True), nullable=False, index=True)
    source = Column(String(32), nullable=False, index=True)
    event_type = Column(String(32), nullable=False, index=True)
    host = Column(String(64), nullable=False, default="target")
    src_ip = Column(String(45), nullable=True, index=True)
    src_port = Column(Integer, nullable=True)
    username = Column(String(128), nullable=True, index=True)
    auth_method = Column(String(32), nullable=True)
    message = Column(Text, nullable=True)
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

    alerts = relationship(
        "Alert",
        secondary="alert_events",
        back_populates="events",
    )


class Alert(Base):
    """Модель инцидента безопасности в таблице alerts.

    Attributes:
        id (UUID): Уникальный идентификатор алерта.
        rule_id (str): Идентификатор сработавшего правила детекции.
        severity (str): Уровень критичности
            (low, medium, high, critical).
        src_ip (str): IP-адрес злоумышленника.
        title (str): Краткий заголовок алерта.
        description (str | None): Подробное описание инцидента.
        count (int): Счётчик срабатываний правила.
        status (str): Статус обработки алерта (new, ack).
        first_seen (datetime): Время первого обнаружения атаки.
        last_seen (datetime): Время последнего обнаружения атаки.
        created_at (datetime): Время создания записи алерта в БД.
        events (list[Event]): Связанные с алертом события.
    """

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
    last_seen = Column(DateTime(timezone=True), server_default=func.now())
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    events = relationship(
        "Event",
        secondary="alert_events",
        back_populates="alerts",
    )


class AlertEvent(Base):
    """Связующая таблица «многие-ко-многим» между алертами и событиями.

    Attributes:
        alert_id (UUID): Внешний ключ на таблицу alerts.
        event_id (UUID): Внешний ключ на таблицу events.
    """

    __tablename__ = "alert_events"

    alert_id = Column(
        UUID(as_uuid=True),
        ForeignKey("alerts.id", ondelete="CASCADE"),
        primary_key=True,
    )
    event_id = Column(
        UUID(as_uuid=True),
        ForeignKey("events.id", ondelete="CASCADE"),
        primary_key=True,
    )


OPEN_ALERT_INDEX = Index(
    "uq_alerts_open_rule_ip",
    Alert.rule_id,
    Alert.src_ip,
    unique=True,
    postgresql_where=Alert.status == "new",
)
