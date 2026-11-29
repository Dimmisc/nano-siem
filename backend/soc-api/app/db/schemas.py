import ipaddress
from datetime import datetime
from typing import List, Literal, Optional
from uuid import UUID, uuid4
from pydantic import BaseModel, ConfigDict, Field, field_validator


# Схема приёма батча сырых логов от агента
class RawLogBatch(BaseModel):
    hostname: str = Field(default="target", min_length=1)
    source: Literal["nginx", "ssh", "nginx_access", "nginx_error", "ssh_auth"]
    logs: List[str]


# Схемы нормализованных событий (результат работы парсера)
class EventCreate(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    ts: datetime
    source: Literal["nginx_access", "nginx_error", "ssh_auth"]
    host: str = Field(default="target", min_length=1)
    src_ip: str
    raw: str = Field(..., max_length=4096)
    dedup_key: str = Field(..., min_length=1)
    method: Optional[str] = None
    path: Optional[str] = None
    query: Optional[str] = None
    status: Optional[int] = Field(None, ge=100, le=599)
    bytes: Optional[int] = Field(default=0, ge=0)
    user_agent: Optional[str] = None
    referer: Optional[str] = None

    @field_validator("src_ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        ipaddress.ip_address(v)
        return v


class EventResponse(EventCreate):
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# Схемы для алертов (результат работы детектора)
RuleIDType = Literal[
    "SSH_BRUTEFORCE",
    "SSH_COMPROMISE",
    "WEB_SCAN",
    "VULN_PATH",
    "SQLI",
]


class AlertCreate(BaseModel):
    rule_id: RuleIDType
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    src_ip: str
    title: str = Field(..., min_length=1)
    description: Optional[str] = None
    event_ids: List[UUID] = Field(default=[], max_length=50)

    @field_validator("src_ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        ipaddress.ip_address(v)
        return v


class AlertResponse(BaseModel):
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
