"""HTTP-эндпоинты для чтения событий безопасности."""

from typing import List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db
from app.crud.crud_event import get_events
from app.schemas.schemas import EventResponse

router = APIRouter(prefix="/events", tags=["Events"])


@router.get("", response_model=List[EventResponse])
async def list_events(
    source: Optional[str] = Query(default=None),
    src_ip: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
):
    """Возвращает список событий с фильтрацией и пагинацией.

    Args:
        source (Optional[str]): Фильтр по источнику лога.
        src_ip (Optional[str]): Фильтр по IP-адресу источника.
        limit (int): Максимальное число возвращаемых записей.
        offset (int): Смещение выборки.
        db (AsyncSession): Асинхронная сессия базы данных.

    Returns:
        list[EventResponse]: Список найденных событий.
    """
    return await get_events(
        db, source=source, src_ip=src_ip, limit=limit, offset=offset
    )
