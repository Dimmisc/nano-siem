import asyncio
from contextlib import asynccontextmanager
from typing import List

import asyncpg
from dotenv import load_dotenv
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.engine import make_url

load_dotenv()

from app.api import alerts, events, ingest
from app.db import models
from app.db.base import DATABASE_URL, Base, engine
from app.redis_client import ALERT_CHANNEL, redis_client


class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: str):
        for connection in self.active_connections:
            try:
                await connection.send_text(message)
            except Exception:
                pass


manager = ConnectionManager()


async def init_db():
    url = make_url(DATABASE_URL)
    db_name = url.database

    sys_conn = await asyncpg.connect(
        user=url.username,
        password=url.password,
        host=url.host,
        port=url.port,
        database="postgres"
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


async def redis_listener():
    pubsub = redis_client.pubsub()
    await pubsub.subscribe(ALERT_CHANNEL)
    async for message in pubsub.listen():
        if message["type"] == "message":
            await manager.broadcast(message["data"])


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    task = asyncio.create_task(redis_listener())
    yield
    task.cancel()


app = FastAPI(title="Nano-SIEM SOC API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(ingest.router, prefix="/api/v1/endpoints", tags=["Ingest"])
app.include_router(events.router, prefix="/api/v1", tags=["Events"])
app.include_router(alerts.router, prefix="/api/v1", tags=["Alerts"])


@app.websocket("/ws/alerts")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
