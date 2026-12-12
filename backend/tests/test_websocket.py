import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import main
from app.main import ConnectionManager


@pytest.mark.asyncio
async def test_connect():
    manager = ConnectionManager()
    client = AsyncMock()

    await manager.connect(client)

    client.accept.assert_awaited_once()
    assert client in manager.active_connections


@pytest.mark.asyncio
async def test_disconnect():
    manager = ConnectionManager()
    client = AsyncMock()

    await manager.connect(client)
    manager.disconnect(client)

    assert client not in manager.active_connections


@pytest.mark.asyncio
async def test_broadcast():
    manager = ConnectionManager()
    first = AsyncMock()
    second = AsyncMock()

    await manager.connect(first)
    await manager.connect(second)

    alert = {"id": "test", "severity": "high"}
    await manager.broadcast(alert)

    first.send_json.assert_awaited_once_with(alert)
    second.send_json.assert_awaited_once_with(alert)


@pytest.mark.asyncio
async def test_empty_broadcast():
    manager = ConnectionManager()

    await manager.broadcast({"id": "test"})

    assert not manager.active_connections


@pytest.mark.asyncio
async def test_failed_connection():
    manager = ConnectionManager()
    client = AsyncMock()
    client.send_json.side_effect = RuntimeError("Disconnected")

    await manager.connect(client)
    await manager.broadcast({"id": "test"})

    assert client not in manager.active_connections
    client.close.assert_awaited_once_with(code=1011)


def test_websocket_endpoint(monkeypatch):
    manager = ConnectionManager()
    monkeypatch.setattr(main, "manager", manager)

    client = TestClient(main.app)

    with client.websocket_connect("/ws/alerts") as socket:
        alert = {"id": "test", "severity": "critical"}

        socket.portal.call(manager.broadcast, alert)

        assert socket.receive_json() == alert

    assert not manager.active_connections


def test_invalid_origin(monkeypatch):
    monkeypatch.setattr(
        main, "ALLOWED_ORIGINS", {"http://localhost:5173"}
    )

    client = TestClient(main.app)

    with pytest.raises(WebSocketDisconnect) as error, client.websocket_connect(
        "/ws/alerts",
        headers={"origin": "https://untrusted.example"},
    ):
        pass

    assert error.value.code == 1008


@pytest.mark.asyncio
async def test_redis_listener(monkeypatch):
    alert = {"id": "test", "severity": "high"}

    async def messages():
        yield {"type": "subscribe", "data": 1}
        yield {"type": "message", "data": "invalid"}
        yield {
            "type": "message",
            "data": '{"id": "test", "severity": "high"}',
        }
        raise asyncio.CancelledError

    pubsub = MagicMock()
    pubsub.subscribe = AsyncMock()
    pubsub.listen.return_value = messages()

    context = MagicMock()
    context.__aenter__.return_value = pubsub

    monkeypatch.setattr(
        main.redis_client, "pubsub", lambda: context
    )

    broadcast = AsyncMock()
    monkeypatch.setattr(main.manager, "broadcast", broadcast)

    with pytest.raises(asyncio.CancelledError):
        await main.redis_alert_listener()

    pubsub.subscribe.assert_awaited_once_with(main.ALERT_CHANNEL)
    broadcast.assert_awaited_once_with(alert)


@pytest.mark.parametrize(
    "alert",
    [
        None,
        [],
        {},
        {"id": "", "severity": "high"},
        {"id": 123, "severity": "high"},
        {"id": "test", "severity": "unknown"},
        {"id": "test"},
    ],
)
def test_invalid_alert_validation(alert):
    assert main.validate_alert(alert) is False


@pytest.mark.parametrize(
    "severity",
    ["low", "medium", "high", "critical"],
)
def test_valid_alert_validation(severity):
    alert = {"id": "test", "severity": severity}
    assert main.validate_alert(alert) is True


@pytest.mark.parametrize(
    "origin",
    [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:4173",
    ],
)
def test_allowed_origin(origin):
    """Проверяет разрешенные источники подключения."""
    client = TestClient(main.app)

    with client.websocket_connect(
        "/ws/alerts",
        headers={"origin": origin},
    ):
        pass