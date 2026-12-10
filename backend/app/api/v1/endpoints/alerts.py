"""HTTP-эндпоинты для просмотра и подтверждения алертов."""

from typing import List, Optional
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db
from app.crud.crud_alert import ack_alert, get_alerts
from app.schemas.schemas import AlertResponse

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.get("", response_model=List[AlertResponse])
async def list_alerts(
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
):
    """Возвращает список алертов с фильтрацией."""
    return await get_alerts(db, status=status, severity=severity, limit=limit, offset=offset)


@router.patch("/{alert_id}/ack")
async def acknowledge_alert(
    alert_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    """Переводит алерт в статус 'ack'."""
    updated = await ack_alert(db, alert_id)
    if not updated:
        raise HTTPException(status_code=404, detail="Alert not found")
    await db.commit()
    return {"id": str(alert_id), "status": "ack"}