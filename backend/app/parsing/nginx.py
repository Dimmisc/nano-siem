import hashlib
import logging
import re
from datetime import datetime, timezone
from typing import Optional

from app.schemas.event import EventCreate, RawLogItem

NGINX_ACCESS_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+'               # IP-адрес клиента
    r'(?P<ident>\S+)\s+'             # ident (почти всегда "-")
    r'(?P<user>\S+)\s+'              # имя авторизованного пользователя (Basic Auth)
    r'\[(?P<timestamp>[^\]]+)\]\s+'  # дата и время запроса
    r'"(?P<request>[^"]*)"\s+'       # строка HTTP-запроса
    r'(?P<status>\d{3})\s+'          # HTTP-код ответа
    r'(?P<bytes>\d+|-)\s+'           # размер ответа в байтах
    r'"(?P<referer>[^"]*)"\s+'       # URL источника перехода
    r'"(?P<user_agent>[^"]*)"'       # User-Agent клиента
)

NGINX_ERROR_PATTERN = re.compile(
    r'^(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'\[(?P<level>\w+)\]\s+'
    r'(?P<pid>\d+)#(?P<tid>\d+):\s+'
    r'(?:\*(?P<conn_id>\d+)\s+)?'
    r'(?P<rest>.+)$'
)

CLIENT_PATTERN = re.compile(r',\s+client:\s+(?P<ip>[^,\s]+)')
REQUEST_PATTERN = re.compile(r',\s+request:\s+"(?P<request>[^"]*)"')

def parse_nginx_access_log(item: RawLogItem) -> Optional[EventCreate]:
    line = item.raw.strip()
    match = NGINX_ACCESS_PATTERN.match(line)

    if not match:
        raise ValueError
        
    data = match.groupdict()

    method: Optional[str] = None
    path: Optional[str] = None
    query: Optional[str] = None

    raw_request = data["request"].strip()
    if raw_request and raw_request != "-":
        req_parts = raw_request.split(" ", 2)
        method = req_parts[0] if len(req_parts) >= 1 else None
        full_url = req_parts[1] if len(req_parts) >= 2 else None

        if full_url:
            if "?" in full_url:
                path, query = full_url.split("?", 1)
            else:
                path = full_url

    ts = datetime.strptime(data["timestamp"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)

    dedup_key = hashlib.sha256(
        f"{item.host}:{item.source}:{line}".encode("utf-8")
    ).hexdigest()

    return EventCreate(
        ts=ts,
        source=item.source,
        event_type="http_request",
        host=item.host,
        src_ip=data["ip"],
        username=None if data["user"] == "-" else data["user"], 
        raw=line,
        dedup_key=dedup_key,
        method=method,
        path=path,
        query=query,
        status=int(data["status"]),
        bytes=0 if data["bytes"] == "-" else int(data["bytes"]),
        referer=None if data["referer"] == "-" else data["referer"],
        user_agent=None if data["user_agent"] == "-" else data["user_agent"],
    )



def parse_nginx_error_log(item: RawLogItem) -> Optional[EventCreate]:
    line = item.raw.strip()
    if not line:
        return None

    match = NGINX_ERROR_PATTERN.match(line)
    if not match:
        return None

    data = match.groupdict()
    level = data["level"]
    rest = data["rest"]

    ts = datetime.strptime(data["timestamp"], "%Y/%m/%d %H:%M:%S").replace(
        tzinfo=timezone.utc
    )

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
            req_parts = req_match.group("request").strip().split(" ", 2)
            method = req_parts[0] if len(req_parts) >= 1 else None
            full_url = req_parts[1] if len(req_parts) >= 2 else None
            if full_url:
                if "?" in full_url:
                    path, query = full_url.split("?", 1)
                else:
                    path = full_url

    dedup_key = hashlib.sha256(
        f"{item.host}:{item.source}:{line}".encode("utf-8")
    ).hexdigest()

    return EventCreate(
        ts=ts,
        source=item.source,
        event_type="nginx_error",
        host=item.host,
        src_ip=src_ip,
        method=method,
        path=path,
        query=query,
        message=f"[{level}] {clean_message}",
        raw=line,
        dedup_key=dedup_key,
    )