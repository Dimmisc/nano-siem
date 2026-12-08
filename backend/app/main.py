"""Точка входа FastAPI-приложения Nano-SIEM SOC API."""

from contextlib import asynccontextmanager
from typing import AsyncGenerator, Dict

import asyncpg
import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.engine import make_url

load_dotenv()

from app.api.v1.api import api_router
from app.core.redis_client import redis_client
from app.db.base import DATABASE_URL, Base, engine
from app.models import models  # noqa: F401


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
    yield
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


if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=False)
