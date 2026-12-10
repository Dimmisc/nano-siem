"""Эндпоинт приёма сырых логов от агента и отправки в Redis Stream."""

import logging
import os
from typing import Dict

from fastapi import APIRouter, Header, HTTPException
from redis.exceptions import RedisError

from app.core.redis_client import RAW_LOGS_STREAM, redis_client
from app.schemas.schemas import RawLogBatch

logger = logging.getLogger(__name__)
router = APIRouter()

SOURCE_MAP: Dict[str, str] = {
    "nginx": "nginx_access",
    "nginx_access": "nginx_access",
    "nginx_error": "nginx_error",
    "ssh": "ssh_auth",
    "ssh_auth": "ssh_auth",
}


def normalize_source(source: str) -> str:
    """Преобразует короткое имя источника агента в формат БД.

    Args:
        source (str): Исходное имя источника от агента.

    Returns:
        str: Нормализованное имя источника (nginx_access,
            nginx_error или ssh_auth).

    Raises:
        ValueError: Если передан неизвестный тип источника.
    """
    if source not in SOURCE_MAP:
        raise ValueError(f"Unsupported log source: {source}")
    return SOURCE_MAP[source]


@router.post("/log_ingest")
async def ingest_logs(
    payload: RawLogBatch,
    x_agent_token: str | None = Header(default=None),
) -> Dict[str, str | int]:
    """Принимает пакет сырых логов и кладёт их в Redis Stream.

    Args:
        payload (RawLogBatch): Пакет строк логов с хостом
            и источником.
        x_agent_token (str | None): Токен авторизации агента
            из HTTP-заголовка.

    Returns:
        Dict[str, str | int]: Статус обработки и число принятых
            строк.

    Raises:
        HTTPException: 500 если токен не настроен на сервере,
            401 при неверном токене, 503 при сбое Redis.
    """
    expected_token = os.getenv("AGENT_TOKEN")
    if not expected_token:
        logger.error("AGENT_TOKEN environment variable is not set")
        raise HTTPException(
            status_code=500,
            detail="Server authentication is not configured",
        )

    if x_agent_token != expected_token:
        raise HTTPException(status_code=401, detail="Invalid X-Agent-Token")

    if not payload.logs:
        return {"status": "ok", "accepted": 0}

    normalized_source = normalize_source(payload.source)
    accepted_count = 0

    try:
        async with redis_client.pipeline(transaction=False) as pipe:
            for raw_line in payload.logs:
                if raw_line.strip():
                    pipe.xadd(
                        RAW_LOGS_STREAM,
                        {
                            "source": normalized_source,
                            "host": payload.hostname,
                            "raw": raw_line[:4096],
                        },
                    )
                    accepted_count += 1
            await pipe.execute()
    except RedisError as exc:
        logger.exception("Failed to push log batch to Redis stream: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Log queue temporarily unavailable",
        ) from exc

    return {"status": "ok", "accepted": accepted_count}
