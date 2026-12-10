"""Зависимости FastAPI для внедрения в эндпоинты."""

from typing import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import AsyncSessionLocal


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Предоставляет асинхронную сессию базы данных для запроса.

    Yields:
        AsyncSession: Активная сессия SQLAlchemy.
    """
    async with AsyncSessionLocal() as session:
        yield session
