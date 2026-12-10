"""Юнит-тесты для схем валидации и эндпоинта приёма логов."""

from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from redis.exceptions import RedisError

from app.api.v1.endpoints.ingest import normalize_source
from app.core.redis_client import RAW_LOGS_STREAM
from app.main import app
from app.schemas.schemas import AlertCreate, EventCreate, RawLogBatch


def test_normalize_source_positive():
    """Проверяет корректное преобразование имён источников агента."""
    assert normalize_source("nginx") == "nginx_access"
    assert normalize_source("ssh") == "ssh_auth"
    assert normalize_source("nginx_error") == "nginx_error"


def test_normalize_source_negative():
    """Проверяет исключение при неизвестном источнике."""
    with pytest.raises(ValueError):
        normalize_source("apache_unknown")


def test_raw_log_batch_limits():
    """Проверяет лимиты длины hostname, строки и размера батча."""
    with pytest.raises(ValidationError):
        RawLogBatch(hostname="a" * 65, source="nginx", logs=["ok"])

    with pytest.raises(ValidationError):
        RawLogBatch(hostname="target", source="nginx", logs=["x" * 4097])

    with pytest.raises(ValidationError):
        RawLogBatch(hostname="target", source="nginx", logs=["line"] * 501)


def test_event_create_positive():
    """Проверяет успешную валидацию нормализованного события."""
    event = EventCreate(
        ts=datetime.now(timezone.utc),
        source="nginx_access",
        event_type="http_request",
        host="target",
        src_ip="203.0.113.7",
        raw="GET /index.html HTTP/1.1 200",
        event_type="http_request",
        dedup_key="test-hash-001",
        method="GET",
        path="/index.html",
        status=200,
    )
    assert event.src_ip == "203.0.113.7"
    assert event.bytes == 0


def test_event_create_invalid_ip():
    """Проверяет отклонение события с некорректным IP-адресом."""
    with pytest.raises(ValidationError):
        EventCreate(
            ts=datetime.now(timezone.utc),
            source="ssh_auth",
            event_type="ssh_auth_failure",
            host="target",
            src_ip="999.999.1.1",
            raw="Failed password",
            dedup_key="test-hash-002",
        )


def test_alert_create_negative_rule():
    """Проверяет отклонение алерта с несуществующим правилом."""
    with pytest.raises(ValidationError):
        AlertCreate(
            rule_id="INVALID_RULE",
            severity="high",
            src_ip="203.0.113.7",
            title="Test alert",
        )


def test_ingest_endpoint_unconfigured_token(monkeypatch):
    """Проверяет возврат 500, если AGENT_TOKEN не задан."""
    monkeypatch.delenv("AGENT_TOKEN", raising=False)
    with patch("app.main.init_db", new_callable=AsyncMock):
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/endpoints/log_ingest",
                json={
                    "hostname": "target",
                    "source": "nginx",
                    "logs": ["test line"],
                },
                headers={"X-Agent-Token": "any_token"},
            )
            assert response.status_code == 500


def test_ingest_endpoint_unauthorized(monkeypatch):
    """Проверяет отказ в доступе (401) при неверном X-Agent-Token."""
    monkeypatch.setenv("AGENT_TOKEN", "secret_test_token")
    with patch("app.main.init_db", new_callable=AsyncMock):
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/endpoints/log_ingest",
                json={
                    "hostname": "target",
                    "source": "nginx",
                    "logs": ["test line"],
                },
                headers={"X-Agent-Token": "wrong_token"},
            )
            assert response.status_code == 401


def test_ingest_endpoint_success_preserves_whitespace(monkeypatch):
    """Проверяет отправку в Redis, пробелы в raw и фильтр пустых."""
    monkeypatch.setenv("AGENT_TOKEN", "secret_test_token")
    mock_pipe = MagicMock()
    mock_pipe.execute = AsyncMock(return_value=[1])
    mock_cm = MagicMock()
    mock_cm.__aenter__ = AsyncMock(return_value=mock_pipe)
    mock_cm.__aexit__ = AsyncMock(return_value=None)

    raw_with_spaces = "  203.0.113.7 - - GET / HTTP/1.1 200  "

    with (
        patch("app.main.init_db", new_callable=AsyncMock),
        patch(
            "app.api.v1.endpoints.ingest.redis_client.pipeline",
            return_value=mock_cm,
        ),
    ):
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/endpoints/log_ingest",
                json={
                    "hostname": "target",
                    "source": "nginx",
                    "logs": [raw_with_spaces, "   ", ""],
                },
                headers={"X-Agent-Token": "secret_test_token"},
            )
            assert response.status_code == 200
            assert response.json() == {"status": "ok", "accepted": 1}
            mock_pipe.xadd.assert_called_once_with(
                RAW_LOGS_STREAM,
                {
                    "source": "nginx_access",
                    "host": "target",
                    "raw": raw_with_spaces,
                },
            )


def test_ingest_endpoint_redis_failure(monkeypatch):
    """Проверяет преобразование сбоя Redis в ответ HTTP 503."""
    monkeypatch.setenv("AGENT_TOKEN", "secret_test_token")
    mock_pipe = MagicMock()
    mock_pipe.execute = AsyncMock(side_effect=RedisError("Connection refused"))
    mock_cm = MagicMock()
    mock_cm.__aenter__ = AsyncMock(return_value=mock_pipe)
    mock_cm.__aexit__ = AsyncMock(return_value=None)

    with (
        patch("app.main.init_db", new_callable=AsyncMock),
        patch(
            "app.api.v1.endpoints.ingest.redis_client.pipeline",
            return_value=mock_cm,
        ),
    ):
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/endpoints/log_ingest",
                json={
                    "hostname": "target",
                    "source": "ssh",
                    "logs": ["Failed password"],
                },
                headers={"X-Agent-Token": "secret_test_token"},
            )
            assert response.status_code == 503
