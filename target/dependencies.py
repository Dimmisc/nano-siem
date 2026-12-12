from typing import AsyncGenerator

from database.core.session import AsyncSessionLocal
from sqlalchemy.ext.asyncio import AsyncSession


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """Создаёт и предоставляет асинхронную сессию базы данных.

    Yields:
        AsyncSession: активная сессия базы данных.
    """
    async with AsyncSessionLocal() as session:
        yield session
