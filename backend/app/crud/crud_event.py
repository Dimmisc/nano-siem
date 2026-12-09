"""CRUD-операции для работы с событиями безопасности в PostgreSQL."""

from typing import List, Optional
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import Event
from app.schemas.schemas import EventCreate


async def create_event(db: AsyncSession, event_in: EventCreate) -> Optional[Event]:
    """Сохраняет нормализованное событие в БД, безопасно игнорируя дубликаты.

    Args:
        db (AsyncSession): Асинхронная сессия базы данных.
        event_in (EventCreate): Валидированные данные события после парсинга.

    Returns:
        Optional[Event]: Созданный объект Event или None, если запись с таким
            dedup_key уже существует.

    Raises:
        SQLAlchemyError: При ошибке выполнения транзакции в PostgreSQL.
    """
    try:
        stmt = (
            pg_insert(Event)
            .values(**event_in.model_dump())
            .on_conflict_do_nothing(index_elements=["dedup_key"])
            .returning(Event)
        )
        result = await db.execute(stmt)
        await db.commit()
        return result.scalar_one_or_none()
    except SQLAlchemyError:
        await db.rollback()
        raise


async def create_events_batch(
    db: AsyncSession,
    events_in: List[EventCreate],
) -> List[Event]:
    """Массово сохраняет события в БД за один запрос, игнорируя дубликаты.

    Args:
        db (AsyncSession): Асинхронная сессия базы данных.
        events_in (List[EventCreate]): Список валидированных событий после парсинга.

    Returns:
        List[Event]: Список реально созданных объектов Event (без отброшенных дубликатов).

    Raises:
        SQLAlchemyError: При ошибке выполнения транзакции в PostgreSQL.
    """
    if not events_in:
        return []

    try:
        values = [event.model_dump() for event in events_in]
        stmt = (
            pg_insert(Event)
            .values(values)
            .on_conflict_do_nothing(index_elements=["dedup_key"])
            .returning(Event)
        )
        result = await db.execute(stmt)
        await db.commit()
        return list(result.scalars().all())
    except SQLAlchemyError:
        await db.rollback()
        raise


async def get_events(
    db: AsyncSession,
    source: Optional[str] = None,
    src_ip: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> List[Event]:
    """Возвращает список событий с фильтрацией и пагинацией.

    Args:
        db (AsyncSession): Асинхронная сессия базы данных.
        source (Optional[str]): Фильтр по источнику лога.
        src_ip (Optional[str]): Фильтр по IP-адресу клиента.
        limit (int): Максимальное количество возвращаемых записей.
        offset (int): Смещение выборки.

    Returns:
        List[Event]: Список объектов событий.
    """
    query = select(Event).order_by(Event.ts.desc()).limit(limit).offset(offset)
    if source:
        query = query.where(Event.source == source)
    if src_ip:
        query = query.where(Event.src_ip == src_ip)

    result = await db.execute(query)
    return list(result.scalars().all())


async def get_events_by_ids(db: AsyncSession, event_ids: List[UUID]) -> List[Event]:
    """Возвращает список событий по списку их идентификаторов.

    Args:
        db (AsyncSession): Асинхронная сессия базы данных.
        event_ids (List[UUID]): Список UUID искомых событий.

    Returns:
        List[Event]: Найденные объекты событий.
    """
    if not event_ids:
        return []
    stmt = select(Event).where(Event.id.in_(event_ids))
    result = await db.execute(stmt)
    return list(result.scalars().all())
