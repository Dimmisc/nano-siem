"""Юнит-тесты CRUD-операций для алертов безопасности."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from app.crud.crud_alert import (
    UnknownEventIDs,
    ack_alert,
    create_or_update_alert,
    get_alerts,
)
from app.schemas.schemas import AlertCreate


def _make_alert(event_ids: list) -> AlertCreate:
    """Создаёт валидные входные данные алерта."""
    return AlertCreate(
        rule_id="SSH_BRUTEFORCE",
        severity="high",
        src_ip="203.0.113.7",
        title="SSH bruteforce",
        event_ids=event_ids,
    )


def test_create_or_update_alert_unknown_events():
    """Проверяет UnknownEventIDs при отсутствующих событиях."""
    db = MagicMock()
    missing_id = uuid4()

    with patch(
        "app.crud.crud_alert.get_events_by_ids",
        new=AsyncMock(return_value=[]),
    ):
        with pytest.raises(UnknownEventIDs) as exc_info:
            asyncio.run(
                create_or_update_alert(db, _make_alert([missing_id]))
            )

    assert str(missing_id) in str(exc_info.value)


def test_create_or_update_alert_links_only_new_events():
    """Проверяет upsert и привязку только новых событий."""
    existing_ev = uuid4()
    new_ev = uuid4()
    alert_id = uuid4()
    saved_alert = object()

    upsert_res = MagicMock()
    upsert_res.scalar_one.return_value = alert_id

    existing_res = MagicMock()
    existing_res.all.return_value = [existing_ev]

    final_res = MagicMock()
    final_res.scalar_one.return_value = saved_alert

    db = MagicMock()
    db.execute = AsyncMock(side_effect=[upsert_res, MagicMock(), final_res])
    db.scalars = AsyncMock(return_value=existing_res)

    events = [
        SimpleNamespace(id=existing_ev),
        SimpleNamespace(id=new_ev),
    ]

    with patch(
        "app.crud.crud_alert.get_events_by_ids",
        new=AsyncMock(return_value=events),
    ):
        got = asyncio.run(
            create_or_update_alert(
                db,
                _make_alert([existing_ev, new_ev]),
            )
        )

    assert got is saved_alert
    assert db.execute.await_count == 3


def test_create_or_update_alert_skips_link_insert_at_limit():
    """Проверяет пропуск вставки связей при лимите 50 событий."""
    new_ev = uuid4()
    alert_id = uuid4()
    saved_alert = object()

    upsert_res = MagicMock()
    upsert_res.scalar_one.return_value = alert_id

    existing_res = MagicMock()
    existing_res.all.return_value = [uuid4() for _ in range(50)]

    final_res = MagicMock()
    final_res.scalar_one.return_value = saved_alert

    db = MagicMock()
    db.execute = AsyncMock(side_effect=[upsert_res, final_res])
    db.scalars = AsyncMock(return_value=existing_res)

    with patch(
        "app.crud.crud_alert.get_events_by_ids",
        new=AsyncMock(return_value=[SimpleNamespace(id=new_ev)]),
    ):
        got = asyncio.run(
            create_or_update_alert(db, _make_alert([new_ev]))
        )

    assert got is saved_alert
    assert db.execute.await_count == 2


def test_get_alerts_with_filters():
    """Проверяет выборку алертов с фильтрами status и severity."""
    row = object()
    scalars_res = MagicMock()
    scalars_res.all.return_value = [row]

    db = MagicMock()
    db.scalars = AsyncMock(return_value=scalars_res)

    got = asyncio.run(
        get_alerts(
            db,
            status="new",
            severity="high",
            limit=20,
            offset=5,
        )
    )

    assert got == [row]
    compiled = str(db.scalars.call_args.args[0])
    assert "alerts.status" in compiled
    assert "alerts.severity" in compiled


def test_ack_alert_found_and_missing():
    """Проверяет True при обновлении и False если алерт не найден."""
    alert_id = uuid4()

    found_res = MagicMock()
    found_res.scalar_one_or_none.return_value = alert_id

    missing_res = MagicMock()
    missing_res.scalar_one_or_none.return_value = None

    db = MagicMock()
    db.execute = AsyncMock(side_effect=[found_res, missing_res])

    assert asyncio.run(ack_alert(db, alert_id)) is True
    assert asyncio.run(ack_alert(db, alert_id)) is False
