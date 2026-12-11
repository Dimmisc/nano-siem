"""Точка входа FastAPI-приложения Nano-SIEM SOC API."""

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager, suppress
from typing import AsyncGenerator, Dict

import asyncpg
import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from redis.exceptions import RedisError
from sqlalchemy.engine import make_url

load_dotenv()

from app.api.v1.api import api_router  # noqa: E402
from app.core.redis_client import ALERT_CHANNEL, redis_client  # noqa: E402
from app.db.base import DATABASE_URL, Base, engine  # noqa: E402
from app.models import models  # noqa: E402, F401

logger = logging.getLogger(__name__)

ALLOWED_ORIGINS = {
    origin.strip()
    for origin in os.getenv(
        "WS_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://127.0.0.1:3000,http://localhost:3000,"
        "http://localhost:4173,http://127.0.0.1:4173",
    ).split(",")
    if origin.strip()
}


class ConnectionManager:
    """Управляет активными подключениями WebSocket.

    Attributes:
        active_connections (set[WebSocket]): Активные подключения клиентов.
    """

    def __init__(self) -> None:
        """Инициализирует множество активных подключений."""
        self.active_connections: set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        """Принимает и регистрирует новое подключение.

        Args:
            websocket (WebSocket): Подключение для регистрации.
        """
        await websocket.accept()
        self.active_connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        """Удаляет отключившегося клиента.

        Args:
            websocket (WebSocket): Подключение для удаления.
        """
        self.active_connections.discard(websocket)

    async def send_alert(self, websocket: WebSocket, alert: dict) -> None:
        """Отправляет уведомление подключённому клиенту.

        Удаляет подключение при ошибке доставки.

        Args:
            websocket (WebSocket): Подключение получателя уведомления.
            alert (dict): Уведомление в виде словаря.
        """
        try:
            await asyncio.wait_for(
                websocket.send_json(alert),
                timeout=5,
            )
        except (TimeoutError, RuntimeError, OSError, WebSocketDisconnect):
            self.disconnect(websocket)

            with suppress(
                TimeoutError,
                RuntimeError,
                OSError,
                WebSocketDisconnect,
            ):
                await asyncio.wait_for(
                    websocket.close(code=1011),
                    timeout=2,
                )

    async def broadcast(self, alert: dict) -> None:
        """Рассылает уведомление всем активным клиентам.

        Args:
            alert (dict): Уведомление для рассылки.
        """
        connections = tuple(self.active_connections)

        await asyncio.gather(
            *(self.send_alert(client, alert) for client in connections)
        )


manager = ConnectionManager()


def validate_alert(alert: object) -> bool:
    """Проверяет обязательные поля уведомления.

    Args:
        alert (object): Входящее уведомление из Redis.

    Returns:
        bool: True, если уведомление корректно.
    """
    if not isinstance(alert, dict):
        logger.warning("Alert must be a dictionary")
        return False

    alert_id = alert.get("id")
    if not isinstance(alert_id, str) or not alert_id.strip():
        logger.warning("Missing or invalid alert ID")
        return False

    severity = alert.get("severity")
    allowed_severities = ("low", "medium", "high", "critical")

    if severity not in allowed_severities:
        logger.warning("Invalid alert severity")
        return False

    return True


async def redis_alert_listener() -> None:
    """Получает уведомления Redis и передаёт их клиентам.

    Подписывается на канал и проверяет сообщения JSON, восстанавливает
    соединение при ошибках Redis.
    """
    while True:
        try:
            async with redis_client.pubsub() as pubsub:
                await pubsub.subscribe(ALERT_CHANNEL)

                async for message in pubsub.listen():
                    if message["type"] != "message":
                        continue

                    try:
                        alert = json.loads(message["data"])
                    except (ValueError, TypeError):
                        logger.warning("Invalid alert JSON")
                        continue

                    if validate_alert(alert):
                        await manager.broadcast(alert)

        except (RedisError, OSError):
            logger.exception("Redis connection lost")
            await asyncio.sleep(2)


async def init_db() -> None:
    """Создаёт целевую базу данных PostgreSQL и таблицы при отсутствии.

    Raises:
        asyncpg.PostgresError: При ошибке подключения к серверу PostgreSQL.
    """
    url = make_url(DATABASE_URL)
    db_name = url.database

    sys_conn = await asyncpg.connect(
        user=url.username,
        password=url.password,
        host=url.host,
        port=url.port,
        database="postgres",
    )
    try:
        exists = await sys_conn.fetchval(
            "SELECT 1 FROM pg_database WHERE datname = $1",
            db_name,
        )
        if not exists:
            safe_db_name = str(db_name).replace('"', '""')
            await sys_conn.execute(f'CREATE DATABASE "{safe_db_name}"')
    finally:
        await sys_conn.close()

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Управляет жизненным циклом приложения при запуске и остановке.

    Args:
        app (FastAPI): Экземпляр веб-приложения FastAPI.

    Yields:
        None: Контекст работы запущенного приложения.
    """
    await init_db()
    listener = asyncio.create_task(redis_alert_listener())

    try:
        yield
    finally:
        listener.cancel()
        with suppress(asyncio.CancelledError):
            await listener
        await redis_client.aclose()
        await engine.dispose()


app = FastAPI(title="Nano-SIEM SOC API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix="/api/v1")


@app.get("/health")
async def health_check() -> Dict[str, str]:
    """Возвращает статус работоспособности сервиса.

    Returns:
        Dict[str, str]: Словарь со статусом сервиса.
    """
    return {"status": "ok"}


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    """Передаёт уведомления подключённым клиентам.

    Проверяет Origin и удаляет отключившихся клиентов.

    Args:
        websocket (WebSocket): Входящее подключение WebSocket.
    """
    origin = websocket.headers.get("origin")

    if origin is not None and origin not in ALLOWED_ORIGINS:
        await websocket.close(code=1008)
        return

    await manager.connect(websocket)

    try:
        while True:
            message = await websocket.receive()

            if message["type"] == "websocket.disconnect":
                break

    except WebSocketDisconnect:
        pass

    finally:
        manager.disconnect(websocket)


if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=False)
