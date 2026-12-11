
from typing import AsyncGenerator
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from httpx import ASGITransport, AsyncClient
from main import app, get_db_session
from database.core.session import Base, User

import pytest_asyncio


@pytest_asyncio.fixture
async def session()->AsyncGenerator[AsyncSession,None]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

        session_maker = async_sessionmaker(
            engine, class_=AsyncSession, expire_on_commit=False
        )
        async with session_maker() as db_session:
            db_session.add(User(login="test_user", password="test_password"))
            await db_session.commit()
            yield db_session
    finally:
        await engine.dispose()

@pytest_asyncio.fixture
async def client(session:AsyncSession)->AsyncGenerator[AsyncClient,None]:
    async def override_get_async_session() -> AsyncGenerator[AsyncSession, None]:
        yield session

    app.dependency_overrides[get_db_session] = override_get_async_session
    
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
        
    app.dependency_overrides.clear()
