"""Парсер журналов аутентификации и подключения SSH."""

import hashlib
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from app.schemas.schemas import EventCreate, EventType

SYSLOG_HEADER_PATTERN = re.compile(
    r"^(?:(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+|"
    r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<syslog_host>\S+)\s+sshd(?:\[\d+\])?:\s+)?(?P<message>.+)$"
)

SSH_RULES: List[Tuple[EventType, re.Pattern]] = [
    (
        "ssh_auth_failure",
        re.compile(
            r"^Failed (?P<auth_method>\S+) for "
            r"(?P<is_invalid>invalid user )?(?P<user>\S+) "
            r"from (?P<ip>\S+) port (?P<port>\d+)"
        ),
    ),
    (
        "ssh_auth_success",
        re.compile(
            r"^Accepted (?P<auth_method>\S+) for (?P<user>\S+) "
            r"from (?P<ip>\S+) port (?P<port>\d+)"
        ),
    ),
    (
        "ssh_invalid_user",
        re.compile(
            r"^Invalid user (?P<user>\S+) from "
            r"(?P<ip>\S+) port (?P<port>\d+)"
        ),
    ),
    (
        "ssh_disconnect",
        re.compile(
            r"^Disconnected from (?:(?:invalid )?user (?P<user>\S+) )?"
            r"(?P<ip>\S+) port (?P<port>\d+)"
        ),
    ),
    (
        "ssh_disconnect",
        re.compile(
            r"^Received disconnect from (?P<ip>\S+) "
            r"port (?P<port>\d+):\d+:\s*(?P<reason>.+)"
        ),
    ),
    (
        "ssh_disconnect",
        re.compile(
            r"^Connection closed by (?:(?:(?:invalid )?user (?P<user>\S+))|"
            r"(?:authenticating user (?P<auth_user>\S+)))?\s*"
            r"(?P<ip>\S+) port (?P<port>\d+)"
        ),
    ),
]


def _parse_syslog_ts(ts_str: Optional[str]) -> datetime:
    """Парсит метку времени SSH-лога или возвращает текущее время UTC.

    Args:
        ts_str: Метка времени в формате ISO 8601 или классическом
            формате syslog.
            Если значение None, используется текущее время UTC.

    Returns:
        datetime: Объект с часовым поясом, приведённый к UTC.

    Raises:
        ValueError: Если метку времени распознанного формата невозможно
            распарсить.
    """
    now = datetime.now(timezone.utc)
    if not ts_str:
        return now

    if "T" in ts_str:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    clean_ts = " ".join(ts_str.split())
    timestamp = datetime.strptime(
        f"{now.year} {clean_ts}",
        "%Y %b %d %H:%M:%S",
    )
    return timestamp.replace(tzinfo=timezone.utc)


def parse_ssh_auth_log(
    line: str,
    host: str,
    seq: int = 0,
) -> Optional[EventCreate]:
    """Парсит строку SSH-лога аутентификации или подключения.

    Args:
        line: Исходная строка syslog или SSH-лога аутентификации.
        host: Имя хоста, связанное со строкой лога.
        seq: Позиция строки в исходном пакете.

    Returns:
        Optional[EventCreate]: Распарсенное событие или None, если строка
            пустая либо не соответствует формату syslog.

    Raises:
        ValueError: Если метку времени или исходный порт невозможно
            преобразовать.
    """
    line = line.strip()
    if not line:
        return None

    header_match = SYSLOG_HEADER_PATTERN.match(line)
    if not header_match:
        return None

    ts = _parse_syslog_ts(header_match.group("timestamp"))
    message = header_match.group("message")

    event_type: EventType = "other"
    fields: Dict[str, Optional[str]] = {}

    for rule_type, pattern in SSH_RULES:
        match = pattern.match(message)
        if match:
            event_type = rule_type
            fields = match.groupdict()
            break

    port_str = fields.get("port")
    src_port = int(port_str) if port_str else None

    dedup_key = hashlib.sha256(
        (f"{host}:ssh_auth:{seq}:{ts.strftime('%Y%m%d%H%M%S')}:{line}".encode("utf-8"))
    ).hexdigest()

    return EventCreate(
        ts=ts,
        source="ssh_auth",
        event_type=event_type,
        host=host,
        src_ip=fields.get("ip"),
        src_port=src_port,
        username=fields.get("user") or fields.get("auth_user"),
        auth_method=fields.get("auth_method"),
        message=message,
        raw=line,
        dedup_key=dedup_key,
    )
