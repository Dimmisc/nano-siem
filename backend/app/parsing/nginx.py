"""Парсеры строк access- и error-журналов Nginx."""

import hashlib
import re
from datetime import datetime, timezone
from typing import Optional

from app.schemas.schemas import EventCreate

NGINX_ACCESS_PATTERN = re.compile(
    r"^(?P<ip>\S+)\s+"
    r"(?P<ident>\S+)\s+"
    r"(?P<user>\S+)\s+"
    r"\[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?P<request>[^"]*)"\s+'
    r"(?P<status>\d{3})\s+"
    r"(?P<bytes>\d+|-)\s+"
    r'"(?P<referer>[^"]*)"\s+'
    r'"(?P<user_agent>[^"]*)"'
    r'(?:\s+"(?P<body_raw>[^"]*)")?'
    r'(?:\s+"(?P<upstream>[^"]*)")?'
)

NGINX_ERROR_HEADER_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"\[(?P<level>\w+)\]\s+"
    r"(?P<pid>\d+)#(?P<tid>\d+):\s+"
    r"(?:\*(?P<conn_id>\d+)\s+)?"
    r"(?P<rest>.+)$"
)

NGINX_HEX_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")
CLIENT_PATTERN = re.compile(r",\s+client:\s+(?P<ip>[^,\s]+)")
REQUEST_PATTERN = re.compile(r',\s+request:\s+"(?P<request>[^"]*)"')


def _decode_nginx_body(raw_body: Optional[str]) -> Optional[str]:
    """Декодирует шестнадцатеричные escape-последовательности Nginx.

    Args:
        raw_body (Optional[str]): Исходное содержимое тела запроса.

    Returns:
        Optional[str]: Декодированное тело или None для пустого значения.
    """
    if not raw_body or raw_body == "-":
        return None
    return NGINX_HEX_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), raw_body)


def _split_request(
    raw_request: str,
) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """Разделяет строку HTTP-запроса на метод, путь и параметры запроса.

    Args:
        raw_request: Исходная строка HTTP-запроса, например
            "GET /index?x=1 HTTP/1.1".

    Returns:
        tuple[Optional[str], Optional[str], Optional[str]]: Метод HTTP,
            URL-путь и строка параметров. Отсутствующие значения равны None.
    """
    cleaned = raw_request.strip()
    if not cleaned or cleaned == "-":
        return None, None, None

    parts = cleaned.split(" ", 2)
    method = parts[0] if len(parts) >= 1 else None
    full_url = parts[1] if len(parts) >= 2 else None

    if not full_url:
        return method, None, None

    if "?" in full_url:
        path, query = full_url.split("?", 1)
        return method, path, query
    return method, full_url, None


def _make_dedup_key(host: str, source: str, line: str, seq: int = 0) -> str:
    """Создаёт стабильный ключ дедупликации SHA-256 для строки лога.

    Args:
        host: Имя хоста, связанное со строкой лога.
        source: Логическое имя источника лога.
        line: Исходная строка лога.
        seq: Позиция строки в исходном пакете.

    Returns:
        str: Ключ дедупликации SHA-256 в шестнадцатеричной форме.
    """
    payload = f"{host}:{source}:{seq}:{line}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def parse_nginx_access_log(
    line: str,
    host: str,
    seq: int = 0,
) -> Optional[EventCreate]:
    """Парсит строку комбинированного access-лога Nginx.

    Args:
        line: Исходная строка access-лога Nginx.
        host: Имя хоста, связанное со строкой лога.
        seq: Позиция строки в исходном пакете.

    Returns:
        Optional[EventCreate]: Распарсенное событие или None, если строка
            пустая либо не соответствует формату access-лога.

    Raises:
        ValueError: Если метку времени или числовое поле невозможно
            преобразовать.
    """
    line = line.strip()
    if not line:
        return None

    match = NGINX_ACCESS_PATTERN.match(line)
    if not match:
        return None

    data = match.groupdict()
    method, path, query = _split_request(data["request"])
    ts = datetime.strptime(
        data["timestamp"],
        "%d/%b/%Y:%H:%M:%S %z",
    ).astimezone(timezone.utc)

    return EventCreate(
        ts=ts,
        source="nginx_access",
        event_type="http_request",
        host=host,
        src_ip=data["ip"],
        username=None if data["user"] == "-" else data["user"],
        message=_decode_nginx_body(data.get("body_raw")),
        raw=line,
        dedup_key=_make_dedup_key(host, "nginx_access", line, seq),
        method=method,
        path=path,
        query=query,
        status=int(data["status"]),
        bytes=0 if data["bytes"] == "-" else int(data["bytes"]),
        referer=None if data["referer"] == "-" else data["referer"],
        user_agent=None if data["user_agent"] == "-" else data["user_agent"],
    )


def parse_nginx_error_log(
    line: str,
    host: str,
    seq: int = 0,
) -> Optional[EventCreate]:
    """Парсит строку error-лога Nginx.

    Args:
        line: Исходная строка error-лога Nginx.
        host: Имя хоста, связанное со строкой лога.
        seq: Позиция строки в исходном пакете.

    Returns:
        Optional[EventCreate]: Распарсенное событие или None, если строка
            пустая либо не соответствует формату error-лога.

    Raises:
        ValueError: Если метку времени лога невозможно преобразовать.
    """
    line = line.strip()
    if not line:
        return None

    match = NGINX_ERROR_HEADER_PATTERN.match(line)
    if not match:
        return None

    data = match.groupdict()
    level = data["level"]
    rest = data["rest"]
    ts = datetime.strptime(
        data["timestamp"],
        "%Y/%m/%d %H:%M:%S",
    ).replace(tzinfo=timezone.utc)

    src_ip: Optional[str] = None
    method: Optional[str] = None
    path: Optional[str] = None
    query: Optional[str] = None
    clean_message = rest

    client_match = CLIENT_PATTERN.search(rest)
    if client_match:
        src_ip = client_match.group("ip")
        clean_message = rest[: client_match.start()].strip()

        tail = rest[client_match.start() :]
        req_match = REQUEST_PATTERN.search(tail)
        if req_match:
            method, path, query = _split_request(req_match.group("request"))

    return EventCreate(
        ts=ts,
        source="nginx_error",
        event_type="nginx_error",
        host=host,
        src_ip=src_ip,
        method=method,
        path=path,
        query=query,
        message=f"[{level}] {clean_message}",
        raw=line,
        dedup_key=_make_dedup_key(host, "nginx_error", line, seq),
    )


def parse_nginx_auto_log(
    line: str,
    host: str,
    seq: int = 0,
) -> Optional[EventCreate]:
    """Автоматически парсит строку access- или error-лога Nginx.

    Args:
        line: Исходная строка access- или error-лога Nginx.
        host: Имя хоста, связанное со строкой лога.
        seq: Позиция строки в исходном пакете.

    Returns:
        Optional[EventCreate]: Распарсенное событие или None, если строка
            не соответствует поддерживаемому формату.
    """
    stripped = line.lstrip()
    if NGINX_ERROR_HEADER_PATTERN.match(stripped):
        return parse_nginx_error_log(stripped, host, seq)
    return parse_nginx_access_log(stripped, host, seq)
