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

RawSourceType = Literal[
    "nginx",
    "ssh",
    "sqli",
    "sql_query",
    "sql_error",
    "sql_auth_failure",
    "nginx_access",
    "nginx_error",
    "ssh_auth",
]


EventSourceType = Literal["nginx_access", "nginx_error", "ssh_auth", "sql"]
EventType = Literal[
    "http_request",
    "nginx_error",
    "ssh_auth_failure",
    "ssh_auth_success",
    "ssh_invalid_user",
    "ssh_disconnect",
    "sqli",
    "sql_query",
    "sql_error",
    "sql_auth_failure",
    "other",
]
SeverityType = Literal["low", "medium", "high", "critical"]

LogLineStr = Annotated[str, Field(max_length=4096)]


class RawLogBatch(BaseModel):
    """Схема пакета сырых логов, поступающих от агента сбора.

    Attributes:
        hostname (str): Имя хоста-источника (1–64 символа).
        source (RawSourceType): Тип источника логов.
        logs (list[str]): Список сырых строк логов
            (до 500 строк за пакет).
    """

    hostname: str = Field(default="target", min_length=1, max_length=64)
    source: RawSourceType
    logs: List[LogLineStr] = Field(..., max_length=500)


class EventCreate(BaseModel):
    """Схема создания нормализованного события после парсинга.

    Attributes:
        id (UUID): Идентификатор события.
        ts (datetime): Время события из лога (или время обработки
            при отсутствии в логе).
        source (EventSourceType): Нормализованный источник лога, включая
            Nginx и SQL-события.
        event_type (EventType): Классифицированный тип события для правил
            детектора, включая SQL-инъекции и SQL-ошибки.
        host (str): Имя хоста (до 64 символов).
        src_ip (str | None): Валидный IPv4 или IPv6 адрес клиента
            (если присутствует в логе).
        src_port (int | None): Исходный TCP-порт клиента
            (1–65535), актуально для SSH.
        username (str | None): Имя пользователя
            (SSH или HTTP Basic Auth).
        auth_method (str | None): Способ аутентификации SSH
            (например, password, publickey).
        message (str | None): Текст сообщения об ошибке
            (nginx_error) или детали события SSH.
        raw (str): Исходная строка лога длиной до 4096 символов.
        dedup_key (str): Ключ дедупликации (до 64 символов).
        method (str | None): HTTP-метод (до 16 символов).
        path (str | None): Путь запроса.
        query (str | None): Query-параметры запроса.
        status (int | None): HTTP-статус код (100–599).
        bytes (int | None): Размер ответа в байтах.
        user_agent (str | None): User-Agent клиента.
        referer (str | None): Referer запроса.
    """

    id: UUID = Field(default_factory=uuid4)
    ts: datetime
    source: EventSourceType
    event_type: EventType
    host: str = Field(default="target", min_length=1, max_length=64)
    src_ip: Optional[str] = None
    src_port: Optional[int] = Field(default=None, ge=1, le=65535)
    username: Optional[str] = Field(default=None, max_length=128)
    auth_method: Optional[str] = Field(default=None, max_length=32)
    message: Optional[str] = None
    raw: str = Field(..., max_length=4096)
    dedup_key: str = Field(..., min_length=1, max_length=64)
    method: Optional[str] = Field(default=None, max_length=16)
    path: Optional[str] = None
    query: Optional[str] = None
    status: Optional[int] = Field(default=None, ge=100, le=599)
    bytes: Optional[int] = Field(default=0, ge=0)
    user_agent: Optional[str] = None
    referer: Optional[str] = None

    @field_validator("src_ip")
    @classmethod
    def validate_ip(cls, value: Optional[str]) -> Optional[str]:
        """Проверяет корректность формата IPv4 или IPv6 адреса.

        Args:
            value (str | None): Строка с IP-адресом или None.

        Returns:
            str | None: Проверенный IP-адрес или None.

        Raises:
            ValueError: Если строка не является корректным IP-адресом.
        """
        if value is not None:
            ipaddress.ip_address(value)
        return value


class EventResponse(EventCreate):
    """Схема представления события при выдаче через API.

    Attributes:
        created_at (datetime): Дата и время сохранения события в БД.
    """

    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ParsedLogBatch(BaseModel):
    """Результат пакетного парсинга сырых логов.

    Attributes:
        events (list[EventCreate]): Список успешно распарсенных
            событий.
        skipped (int): Количество пропущенных строк (пустые или
            без совпадения).
        errors (int): Количество строк с ошибкой валидации
            или парсинга.
    """

    events: List[EventCreate] = Field(default_factory=list)
    skipped: int = Field(default=0, ge=0)
    errors: int = Field(default=0, ge=0)


class AlertCreate(BaseModel):
    """Схема создания алерта детектором угроз.

    Attributes:
        rule_id (RuleIDType): Идентификатор правила детекции.
        severity (SeverityType): Уровень критичности инцидента.
        src_ip (str): IP-адрес источника угрозы.
        title (str): Заголовок алерта (до 255 символов).
        description (str | None): Детальное описание.
        event_ids (list[UUID]): Список UUID связанных событий
            (до 50 штук).
    """

    rule_id: RuleIDType
    severity: SeverityType = "medium"
    src_ip: str
    title: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    event_ids: List[UUID] = Field(default_factory=list, max_length=50)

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
        severity (SeverityType): Уровень критичности.
        src_ip (str): IP-адрес источника.
        title (str): Заголовок алерта.
        description (str | None): Описание.
        count (int): Количество срабатываний.
        event_ids (list[UUID]): Список идентификаторов связанных
            событий.
        status (str): Текущий статус (new или ack).
        first_seen (datetime): Время первого события.
        last_seen (datetime): Время последнего события.
        created_at (datetime): Время создания записи в БД.
    """

    id: UUID
    rule_id: RuleIDType
    severity: SeverityType
    src_ip: str
    title: str
    description: Optional[str] = None
    count: int
    event_ids: List[UUID] = Field(default_factory=list)
    status: Literal["new", "ack"]
    first_seen: datetime
    last_seen: datetime
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
