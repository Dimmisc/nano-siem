"""Юнит-тесты CRUD событий и оставшихся веток схем и ingest."""

import asyncio
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from app.crud import create_event, get_events, get_events_by_ids
from app.crud.crud_event import create_events_batch
from app.main import app
from app.schemas.schemas import (
    AlertCreate,
    AlertResponse,
    EventCreate,
    EventResponse,
    ParsedLogBatch,
)


def _make_event() -> EventCreate:
    """Создаёт валидное тестовое событие."""
    return EventCreate(
        ts=datetime.now(timezone.utc),
        source="nginx_access",
        event_type="http_request",
        host="target",
        src_ip="203.0.113.7",
        raw="GET / HTTP/1.1 200",
        dedup_key="dedup-test-1",
    )


def test_create_event_success():
    """Проверяет возврат созданного события после commit."""
    created = object()
    result = MagicMock()
    result.scalar_one_or_none.return_value = created

    db = MagicMock()
    db.execute = AsyncMock(return_value=result)
    db.commit = AsyncMock()
    db.rollback = AsyncMock()

    got = asyncio.run(create_event(db, _make_event()))

    assert got is created
    db.commit.assert_awaited_once()
    db.rollback.assert_not_awaited()


def test_create_event_rollback_on_error():
    """Проверяет rollback при SQLAlchemyError в create_event."""
    db = MagicMock()
    db.execute = AsyncMock(side_effect=SQLAlchemyError("db fail"))
    db.commit = AsyncMock()
    db.rollback = AsyncMock()

    with pytest.raises(SQLAlchemyError):
        asyncio.run(create_event(db, _make_event()))

    db.rollback.assert_awaited_once()
    db.commit.assert_not_awaited()


def test_create_events_batch_empty():
    """Проверяет ранний возврат для пустого списка событий."""
    db = MagicMock()
    db.execute = AsyncMock()

    got = asyncio.run(create_events_batch(db, []))

    assert got == []
    db.execute.assert_not_awaited()


def test_create_events_batch_success():
    """Проверяет массовую вставку событий с commit."""
    first = object()
    scalars = MagicMock()
    scalars.all.return_value = [first]
    result = MagicMock()
    result.scalars.return_value = scalars

    db = MagicMock()
    db.execute = AsyncMock(return_value=result)
    db.commit = AsyncMock()
    db.rollback = AsyncMock()

    got = asyncio.run(create_events_batch(db, [_make_event()]))

    assert got == [first]
    db.commit.assert_awaited_once()
    db.rollback.assert_not_awaited()


def test_create_events_batch_rollback_on_error():
    """Проверяет rollback при SQLAlchemyError в батче."""
    db = MagicMock()
    db.execute = AsyncMock(side_effect=SQLAlchemyError("batch fail"))
    db.commit = AsyncMock()
    db.rollback = AsyncMock()

    with pytest.raises(SQLAlchemyError):
        asyncio.run(create_events_batch(db, [_make_event()]))

    db.rollback.assert_awaited_once()
    db.commit.assert_not_awaited()


def test_get_events_with_filters():
    """Проверяет выборку событий с фильтрами source и src_ip."""
    row = object()
    scalars = MagicMock()
    scalars.all.return_value = [row]
    result = MagicMock()
    result.scalars.return_value = scalars

    db = MagicMock()
    db.execute = AsyncMock(return_value=result)

    got = asyncio.run(
        get_events(
            db,
            source="nginx_access",
            src_ip="203.0.113.7",
            limit=10,
            offset=5,
        )
    )

    assert got == [row]
    compiled = str(db.execute.call_args.args[0])
    assert "events.source" in compiled
    assert "events.src_ip" in compiled


def test_get_events_by_ids_empty():
    """Проверяет ранний возврат при пустом списке UUID."""
    db = MagicMock()
    db.execute = AsyncMock()

    got = asyncio.run(get_events_by_ids(db, []))

    assert got == []
    db.execute.assert_not_awaited()


def test_get_events_by_ids_success():
    """Проверяет выборку событий по списку UUID."""
    row = object()
    scalars = MagicMock()
    scalars.all.return_value = [row]
    result = MagicMock()
    result.scalars.return_value = scalars

    db = MagicMock()
    db.execute = AsyncMock(return_value=result)

    got = asyncio.run(get_events_by_ids(db, [uuid4()]))

    assert got == [row]
    db.execute.assert_awaited_once()


def test_alert_create_invalid_ip():
    """Проверяет отклонение невалидного IP в AlertCreate."""
    with pytest.raises(ValidationError):
        AlertCreate(
            rule_id="SSH_BRUTEFORCE",
            severity="high",
            src_ip="999.999.1.1",
            title="Bruteforce",
        )


def test_response_and_batch_schemas():
    """Проверяет EventResponse, ParsedLogBatch и AlertResponse."""
    now = datetime.now(timezone.utc)
    event = _make_event()
    batch = ParsedLogBatch(events=[event], skipped=1, errors=0)
    event_resp = EventResponse(**event.model_dump(), created_at=now)
    alert_resp = AlertResponse(
        id=uuid4(),
        rule_id="WEB_SCAN",
        severity="medium",
        src_ip="203.0.113.7",
        title="Scan",
        count=3,
        event_ids=[event.id],
        status="new",
        first_seen=now,
        last_seen=now,
        created_at=now,
    )

    assert len(batch.events) == 1
    assert event_resp.created_at == now
    assert alert_resp.status == "new"


def test_ingest_endpoint_empty_logs(monkeypatch):
    """Проверяет ранний ответ при пустом списке logs."""
    monkeypatch.setenv("AGENT_TOKEN", "secret_test_token")
    with (
        patch("app.main.init_db", new_callable=AsyncMock),
        patch(
            "app.api.v1.endpoints.ingest.redis_client.pipeline"
        ) as mock_pipeline,
    ):
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/endpoints/log_ingest",
                json={
                    "hostname": "target",
                    "source": "nginx",
                    "logs": [],
                },
                headers={"X-Agent-Token": "secret_test_token"},
            )
            assert response.status_code == 200
            assert response.json() == {"status": "ok", "accepted": 0}
            mock_pipeline.assert_not_called()
