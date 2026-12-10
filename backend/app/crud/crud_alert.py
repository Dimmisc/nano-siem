"""Запросы к алертам. Все изменения остаются в транзакции вызывающего кода."""

from uuid import UUID

from sqlalchemy import case, func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.crud.crud_event import get_events_by_ids
from app.models.models import Alert, AlertEvent
from app.schemas.schemas import AlertCreate

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
MAX_ALERT_EVENTS = 50


class UnknownEventIDs(ValueError):
    """Некоторые события, переданные детектором, отсутствуют в БД."""


async def create_or_update_alert(
    db: AsyncSession, alert_in: AlertCreate
) -> Alert:
    """Атомарно агрегирует открытый алерт по rule_id и src_ip.

    Счётчик растёт на каждый вызов, критичность только повышается.
    Хранятся первые 50 связанных событий. Commit делает вызывающий
    код.

    Args:
        db (AsyncSession): Асинхронная сессия базы данных.
        alert_in (AlertCreate): Данные алерта от детектора.

    Returns:
        Alert: Созданный или обновлённый алерт со списком events.

    Raises:
        UnknownEventIDs: Если часть event_ids не найдена в БД.
    """

    events = await get_events_by_ids(db, alert_in.event_ids)
    missing = set(alert_in.event_ids) - {event.id for event in events}
    if missing:
        raise UnknownEventIDs(
            "Unknown event_ids: " + ", ".join(sorted(map(str, missing)))
        )

    stmt = insert(Alert).values(**alert_in.model_dump(exclude={"event_ids"}))
    escalates = (
        case(SEVERITY_RANK, value=Alert.severity, else_=-1)
        < SEVERITY_RANK[alert_in.severity]
    )
    stmt = stmt.on_conflict_do_update(
        index_elements=[Alert.rule_id, Alert.src_ip],
        index_where=text("status = 'new'"),
        set_={
            "count": Alert.count + 1,
            "last_seen": func.greatest(
                Alert.last_seen, func.clock_timestamp()
            ),
            "severity": case(
                (escalates, stmt.excluded.severity), else_=Alert.severity
            ),
            "title": case((escalates, stmt.excluded.title), else_=Alert.title),
            "description": case(
                (escalates, stmt.excluded.description), else_=Alert.description
            ),
        },
    ).returning(Alert.id)
    alert_id = (await db.execute(stmt)).scalar_one()

    # Upsert удерживает блокировку строки до commit: лимит связей
    #также защищён от гонки.
    existing_ids = set(
        (
            await db.scalars(
                select(AlertEvent.event_id).where(
                    AlertEvent.alert_id == alert_id
                )
            )
        ).all()
    )
    new_ids = [event.id for event in events if event.id not in existing_ids]
    new_ids = new_ids[: max(0, MAX_ALERT_EVENTS - len(existing_ids))]
    if new_ids:
        await db.execute(
            insert(AlertEvent)
            .values(
                [
                    {"alert_id": alert_id, "event_id": event_id}
                    for event_id in new_ids
                ]
            )
            .on_conflict_do_nothing()
        )

    result = await db.execute(
        select(Alert)
        .options(selectinload(Alert.events))
        .where(Alert.id == alert_id)
        .execution_options(populate_existing=True)
    )
    return result.scalar_one()


async def get_alerts(
    db: AsyncSession,
    status: str | None = None,
    severity: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[Alert]:
    """Возвращает алерты с фильтрацией и пагинацией.

    Args:
        db (AsyncSession): Асинхронная сессия базы данных.
        status (str | None): Фильтр по статусу (new или ack).
        severity (str | None): Фильтр по критичности.
        limit (int): Максимум записей в выдаче.
        offset (int): Смещение выборки.

    Returns:
        list[Alert]: Алерты с подгруженными событиями.
    """
    query = (
        select(Alert)
        .options(selectinload(Alert.events))
        .order_by(Alert.created_at.desc(), Alert.id.desc())
    )
    if status:
        query = query.where(Alert.status == status)
    if severity:
        query = query.where(Alert.severity == severity)
    return list((await db.scalars(query.limit(limit).offset(offset))).all())


async def ack_alert(db: AsyncSession, alert_id: UUID) -> bool:
    """Подтверждает алерт, сохраняя времена и счётчик.

    Args:
        db (AsyncSession): Асинхронная сессия базы данных.
        alert_id (UUID): Идентификатор алерта.

    Returns:
        bool: True, если алерт найден и переведён в ack.
    """
    result = await db.execute(
        update(Alert)
        .where(Alert.id == alert_id)
        .values(status="ack")
        .returning(Alert.id)
    )
    return result.scalar_one_or_none() is not None
