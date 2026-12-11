import uuid

from sqlalchemy import Column, String, Uuid, select
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, AsyncAttrs
from settings import settings
DATABASE_URL = "sqlite+aiosqlite:///./database/core/target.db"

engine = create_async_engine(DATABASE_URL, echo=True)
AsyncSessionLocal = sessionmaker(
    engine, class_=AsyncSession, expire_on_commit=False)
Base = declarative_base(cls=AsyncAttrs)


class User(Base):
    """Класс пользователя сайта-мишени.

    Представляет пользователя в таблице базы данных.
    """
    __tablename__ = "users"
    id = Column(Uuid(as_uuid=True), primary_key=True,
                index=True, default=uuid.uuid4)
    login = Column(String, unique=True, index=True)
    password = Column(String)


async def create_db_and_tables():
    """Инициализация базы данных и создание таблиц.

    Создаёт таблицы и добавляет пользователя-администратора,
    если такой пользователь ещё не существует.
    """
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        result = await session.execute(select(User).where(User.login == settings.USER_LOGIN))
        if not result.scalar_one_or_none():
            admin_user = User(login=settings.USER_LOGIN,
                              password=settings.USER_PASS)
            session.add(admin_user)
            await session.commit()
