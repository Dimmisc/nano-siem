
"""SOC API and real-time security alert delivery."""

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager, suppress

import asyncpg
from dotenv import load_dotenv
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from redis.exceptions import RedisError
from sqlalchemy.engine import make_url

# Load environment variables before initializing database clients.
load_dotenv()

from app.api import alerts, events, ingest  # noqa: E402
from app.db import models  # noqa: E402, F401
from app.db.base import DATABASE_URL, Base, engine  # noqa: E402
from app.redis_client import ALERT_CHANNEL, redis_client  # noqa: E402


logger = logging.getLogger(__name__)

ALLOWED_ORIGINS = {
    origin.strip()
    for origin in os.getenv(
        "WS_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:4173,http://127.0.0.1:4173",
    ).split(",")
    if origin.strip()
}


class ConnectionManager:
    """Manages active WebSocket connections."""

    def __init__(self):
        """Initialize the set of active connections."""
        self.active_connections: set[WebSocket] = set()

    async def connect(self, websocket: WebSocket):
        """Accepts and registers a new connection.

        Args:
            websocket: WebSocket connection to register.
        """
        await websocket.accept()
        self.active_connections.add(websocket)

    def disconnect(self, websocket: WebSocket):
        """Removes a disconnected client.

        Args:
            websocket: WebSocket connection to remove.
        """
        self.active_connections.discard(websocket)

    async def send_alert(self, websocket: WebSocket, alert: dict):
        """Sends an alert to a connected client.

        Removes the connection if delivery fails.

        Args:
            websocket: WebSocket connection receiving the alert.
            alert: Security alert represented as a dictionary.
        """
        try:
            await asyncio.wait_for(
                websocket.send_json(alert),
                timeout=5,
            )
        except (TimeoutError, RuntimeError, OSError, WebSocketDisconnect):
            self.disconnect(websocket)

            with suppress(
                TimeoutError, RuntimeError, OSError, WebSocketDisconnect
            ):
                await asyncio.wait_for(
                    websocket.close(code=1011),
                    timeout=2,
                )

    async def broadcast(self, alert: dict):
        """Broadcasts an alert to all active clients.

        Args:
            alert: Security alert to distribute.
        """
        connections = tuple(self.active_connections)

        await asyncio.gather(
            *(self.send_alert(client, alert) for client in connections)
        )


manager = ConnectionManager()


def validate_alert(alert: object) -> bool:
    """Validates required fields of an incoming alert.

    Args:
        alert: Incoming notification from Redis.

    Returns:
        True if the notification is valid.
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


async def redis_alert_listener():
    """Receives Redis alerts and forwards them to WebSocket clients.

    Subscribes to the alert channel, validates JSON messages,
    and reconnects after Redis connection errors.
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


async def init_db():
    """Create the database and initialize its tables."""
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
            "SELECT 1 FROM pg_database WHERE datname = $1", db_name
        )
        if not exists:
            await sys_conn.execute(f'CREATE DATABASE "{db_name}"')
    finally:
        await sys_conn.close()

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application startup and shutdown.

    Args:
        app: FastAPI application instance.

    Yields:
        None while the application is running.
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


app = FastAPI(title="Nano-SIEM SOC API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(
    ingest.router, prefix="/api/v1/endpoints", tags=["Ingest"]
)

app.include_router(
    events.router, prefix="/api/v1/endpoints", tags=["Events"]
)

app.include_router(
    alerts.router, prefix="/api/v1/endpoints", tags=["Alerts"]
)


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    """Streams security alerts to connected clients.

    Checks the browser origin and removes disconnected clients.

    Args:
        websocket: Incoming WebSocket connection.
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
