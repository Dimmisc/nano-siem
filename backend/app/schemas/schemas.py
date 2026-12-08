"""Pydantic-схемы валидации входящих и исходящих данных."""

import ipaddress
from datetime import datetime
from typing import Annotated, List, Literal, Optional
from uuid import UUID, uuid4
from pydantic import BaseModel, ConfigDict, Field, field_validator

RuleIDType = Literal[
    "SSH_BRUTEFORCE",
    "SSH_COMPROMISE",
    "WEB_SCAN",
    "VULN_PATH",
    "SQLI",
]

LogLineStr = Annotated[str, Field(max_length=4096)]


class RawLogBatch(BaseModel):
    """Схема пакета сырых логов, поступающих от агента сбора.

    Attributes:
        hostname (str): Имя хоста-источника (от 1 до 64 символов).
        source (str): Тип источника логов.
        logs (list[str]): Список необработанных строк логов (до 500 строк за пакет).
    """

    hostname: str = Field(default="target", min_length=1, max_length=64)
    source: Literal["nginx", "ssh", "nginx_access", "nginx_error", "ssh_auth"]
    logs: List[LogLineStr] = Field(..., max_length=500)


class EventCreate(BaseModel):
    """Схема создания нормализованного события после парсинга.

    Attributes:
        id (UUID): Идентификатор события.
        ts (datetime): Время события из лога.
        source (str): Нормализованный источник лога.
        host (str): Имя хоста (до 64 символов).
        src_ip (str): Валидный IPv4 или IPv6 адрес клиента.
        raw (str): Исходная строка лога длиной до 4096 символов.
        dedup_key (str): Ключ дедупликации (до 64 символов).
        method (str | None): HTTP-метод (до 16 символов).
        path (str | None): Путь запроса.
        query (str | None): Query-параметры запроса.
        status (int | None): HTTP-статус код (100-599).
        bytes (int | None): Размер ответа в байтах.
        user_agent (str | None): User-Agent клиента.
        referer (str | None): Referer запроса.
    """

    id: UUID = Field(default_factory=uuid4)
    ts: datetime
    source: Literal["nginx_access", "nginx_error", "ssh_auth"]
    host: str = Field(default="target", min_length=1, max_length=64)
    src_ip: str
    raw: str = Field(..., max_length=4096)
    dedup_key: str = Field(..., min_length=1, max_length=64)
    method: Optional[str] = Field(default=None, max_length=16)
    path: Optional[str] = None
    query: Optional[str] = None
    status: Optional[int] = Field(None, ge=100, le=599)
    bytes: Optional[int] = Field(default=0, ge=0)
    user_agent: Optional[str] = None
    referer: Optional[str] = None

    @field_validator("src_ip")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        """Проверяет корректность формата IPv4 или IPv6 адреса.

        Args:
            value (str): Строковое представление IP-адреса.

        Returns:
            str: Проверенный IP-адрес.

        Raises:
            ValueError: Если строка не является корректным IP-адресом.
        """
        ipaddress.ip_address(value)
        return value


class EventResponse(EventCreate):
    """Схема представления события при выдаче через API.

    Attributes:
        created_at (datetime): Дата и время сохранения события в БД.
    """

    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AlertCreate(BaseModel):
    """Схема создания алерта детектором угроз.

    Attributes:
        rule_id (RuleIDType): Идентификатор правила детекции.
        severity (str): Уровень критичности инцидента.
        src_ip (str): IP-адрес источника угрозы.
        title (str): Заголовок алерта (до 255 символов).
        description (str | None): Детальное описание.
        event_ids (list[UUID]): Список UUID связанных событий (до 50 штук).
    """

    rule_id: RuleIDType
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    src_ip: str
    title: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    event_ids: List[UUID] = Field(default=[], max_length=50)

    @field_validator("src_ip")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        """Проверяет корректность формата IPv4 или IPv6 адреса.

        Args:
            value (str): Строковое представление IP-адреса.

        Returns:
            str: Проверенный IP-адрес.

        Raises:
            ValueError: Если строка не является корректным IP-адресом.
        """
        ipaddress.ip_address(value)
        return value


class AlertResponse(BaseModel):
    """Схема представления алерта при выдаче через API.

    Attributes:
        id (UUID): Уникальный идентификатор алерта.
        rule_id (RuleIDType): Идентификатор правила.
        severity (str): Уровень критичности.
        src_ip (str): IP-адрес источника.
        title (str): Заголовок алерта.
        description (str | None): Описание.
        count (int): Количество срабатываний.
        event_ids (list[UUID]): Список идентификаторов связанных событий.
        status (str): Текущий статус (new или ack).
        first_seen (datetime): Время первого события.
        last_seen (datetime): Время последнего события.
        created_at (datetime): Время создания записи в БД.
    """

    id: UUID
    rule_id: RuleIDType
    severity: Literal["low", "medium", "high", "critical"]
    src_ip: str
    title: str
    description: Optional[str] = None
    count: int
    event_ids: List[UUID] = []
    status: Literal["new", "ack"]
    first_seen: datetime
    last_seen: datetime
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
