from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List, Optional
from app.db.base import get_db
from app.db.models import Event
from app.db.schemas import EventResponse

router = APIRouter()


@router.get("/events", response_model=List[EventResponse])
async def get_events(
        source: Optional[str] = None,
        src_ip: Optional[str] = None,
        limit: int = Query(50, le=200),
        offset: int = 0,
        db: AsyncSession = Depends(get_db)
):
    query = select(Event).order_by(Event.ts.desc()).limit(limit).offset(offset)
    if source: query = query.where(Event.source == source)
    if src_ip: query = query.where(Event.src_ip == src_ip)

    result = await db.execute(query)
    return result.scalars().all()