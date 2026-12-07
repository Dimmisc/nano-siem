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

load_dotenv()

from app.api import alerts, events, ingest
from app.db import models
from app.db.base import DATABASE_URL, Base, engine
from app.redis_client import ALERT_CHANNEL, redis_client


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

                    if isinstance(alert, dict):
                        await manager.broadcast(alert)

        except (RedisError, OSError):
            logger.exception("Redis connection lost")
            await asyncio.sleep(2)


async def init_db():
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
