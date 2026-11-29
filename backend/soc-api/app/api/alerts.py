import json
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.base import get_db
from app.db.models import Alert, Event
from app.db.schemas import AlertCreate, AlertResponse
from app.redis_client import ALERT_CHANNEL, redis_client

router = APIRouter()


def _to_alert_response(alert: Alert) -> AlertResponse:
    return AlertResponse(
        id=alert.id,
        rule_id=alert.rule_id,
        severity=alert.severity,
        src_ip=alert.src_ip,
        title=alert.title,
        description=alert.description,
        count=alert.count,
        event_ids=[ev.id for ev in alert.events],
        status=alert.status,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        created_at=alert.created_at,
    )


@router.post("/alerts", response_model=AlertResponse)
async def create_alert(alert_data: AlertCreate, db: AsyncSession = Depends(get_db)):
    events = []
    if alert_data.event_ids:
        stmt_events = select(Event).where(Event.id.in_(alert_data.event_ids))
        events = list((await db.execute(stmt_events)).scalars().all())

    new_alert = Alert(
        rule_id=alert_data.rule_id,
        severity=alert_data.severity,
        src_ip=alert_data.src_ip,
        title=alert_data.title,
        description=alert_data.description,
        events=events,
    )
    db.add(new_alert)
    await db.commit()

    stmt = select(Alert).options(selectinload(Alert.events)).where(Alert.id == new_alert.id)
    saved_alert = (await db.execute(stmt)).scalar_one()

    resp = _to_alert_response(saved_alert)
    await redis_client.publish(ALERT_CHANNEL, json.dumps(resp.model_dump(mode="json")))

    return resp


@router.get("/alerts", response_model=List[AlertResponse])
async def get_alerts(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
):
    query = (
        select(Alert)
        .options(selectinload(Alert.events))
        .order_by(Alert.created_at.desc())
        .limit(100)
    )
    if status:
        query = query.where(Alert.status == status)
    if severity:
        query = query.where(Alert.severity == severity)

    alerts = (await db.execute(query)).scalars().all()
    return [_to_alert_response(a) for a in alerts]


@router.patch("/alerts/{alert_id}/ack")
async def ack_alert(alert_id: UUID, db: AsyncSession = Depends(get_db)):
    stmt = update(Alert).where(Alert.id == alert_id).values(status="ack").returning(Alert.id)
    result = await db.execute(stmt)
    if not result.scalar_one_or_none():
        raise HTTPException(status_code=404, detail="Alert not found")
    await db.commit()
    return {"status": "acknowledged", "id": alert_id}
