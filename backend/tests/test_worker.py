"""Unit-тесты движка детекции угроз и функций обработки soc-worker."""

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app import worker
from app.detection.engine import RuleEngine
from app.schemas.schemas import AlertCreate, EventCreate

TEST_RULES_YAML = """
rules:
  - id: SSH_BRUTEFORCE
    enabled: true
    type: threshold
    severity: high
    title: "Подбор пароля SSH"
    description: "Превышен порог ошибок входа"
    match:
      source: ssh_auth
      event_type: ssh_auth_failure
    redis_key: "bf:ssh:{src_ip}"
    threshold: 5
    window_seconds: 60

  - id: SSH_COMPROMISE
    enabled: true
    type: sequence
    severity: critical
    title: "Компрометация SSH"
    description: "Успешный вход после серии ошибок"
    match:
      source: ssh_auth
      event_type: ssh_auth_success
    require_prior_key: "bf:ssh:{src_ip}"
    min_prior_count: 3

  - id: WEB_SCAN
    enabled: true
    type: unique_threshold
    severity: medium
    title: "Сканирование сайта"
    description: "Перебор несуществующих путей"
    match:
      source: nginx_access
      statuses: [403, 404]
    redis_key: "scan:web:{src_ip}"
    unique_field: path
    threshold: 15
    window_seconds: 60

  - id: VULN_PATH
    enabled: true
    type: regex_any
    severity: medium
    title: "Запрос уязвимого пути"
    description: "Обращение к скрытым файлам"
    match:
      source: nginx_access
    fields: [path]
    patterns:
      - '(?i)^/\\.env'
      - '(?i)/wp-login\\.php'
"""


class FakeRedis:
    """Минимальная асинхронная имитация Redis для unit-тестов детектора."""

    def __init__(self) -> None:
        self.kv: dict[str, int] = {}
        self.sets: dict[str, set[str]] = {}
        self.ttls: dict[str, int] = {}

    async def incr(self, key: str) -> int:
        self.kv[key] = self.kv.get(key, 0) + 1
        return self.kv[key]

    async def get(self, key: str) -> str | None:
        val = self.kv.get(key)
        return str(val) if val is not None else None

    async def expire(self, key: str, seconds: int) -> bool:
        self.ttls[key] = seconds
        return True

    async def ttl(self, key: str) -> int:
        return self.ttls.get(key, -1)

    async def sadd(self, key: str, value: str) -> int:
        bucket = self.sets.setdefault(key, set())
        before = len(bucket)
        bucket.add(value)
        return 1 if len(bucket) > before else 0

    async def scard(self, key: str) -> int:
        return len(self.sets.get(key, set()))


def _make_engine(tmp_path: Path) -> tuple[RuleEngine, FakeRedis]:
    rules_file = tmp_path / "rules.yaml"
    rules_file.write_text(TEST_RULES_YAML, encoding="utf-8")
    fake_redis = FakeRedis()
    return RuleEngine(str(rules_file), fake_redis), fake_redis  # type: ignore[arg-type]


def _make_event(**overrides: Any) -> EventCreate:
    base: dict[str, Any] = {
        "ts": datetime.now(timezone.utc),
        "source": "nginx_access",
        "event_type": "http_request",
        "host": "target",
        "src_ip": "10.0.0.10",
        "raw": "raw line",
        "dedup_key": uuid4().hex,
        "method": "GET",
        "path": "/",
        "status": 200,
    }
    base.update(overrides)
    return EventCreate(**base)


def test_extract_messages_resp2_and_resp3() -> None:
    """Проверяет распаковку форматов RESP2 и RESP3 из xreadgroup."""
    resp2 = [("soc:raw_logs", [("1-0", {"raw": "a"}), ("1-1", {"raw": "b"})])]
    assert worker._extract_messages(resp2) == [("1-0", {"raw": "a"}), ("1-1", {"raw": "b"})]

    resp3_flat = {"soc:raw_logs": [("2-0", {"raw": "c"})]}
    assert worker._extract_messages(resp3_flat) == [("2-0", {"raw": "c"})]

    resp3_nested = {"soc:raw_logs": [[("3-0", {"raw": "d"})]]}
    assert worker._extract_messages(resp3_nested) == [("3-0", {"raw": "d"})]


def test_engine_ssh_bruteforce_and_compromise(tmp_path: Path) -> None:
    """Проверяет срабатывание SSH_BRUTEFORCE, SSH_COMPROMISE и отсутствие ложных тревог."""
    engine, _ = _make_engine(tmp_path)

    async def scenario() -> None:
        # 1. Обычный юзер: 2 ошибки + успешный вход -> алертов быть не должно
        for _ in range(2):
            ev = _make_event(
                source="ssh_auth",
                event_type="ssh_auth_failure",
                src_ip="10.0.0.1",
                username="user1",
            )
            assert await engine.evaluate(ev) == []

        ok_normal = _make_event(
            source="ssh_auth",
            event_type="ssh_auth_success",
            src_ip="10.0.0.1",
            username="user1",
        )
        assert await engine.evaluate(ok_normal) == []

        # 2. Атакующий: 4 ошибки (тихо), на 5-й -> SSH_BRUTEFORCE
        for i in range(5):
            ev = _make_event(
                source="ssh_auth",
                event_type="ssh_auth_failure",
                src_ip="10.0.0.99",
                username="test_user",
            )
            alerts = await engine.evaluate(ev)
            if i < 4:
                assert alerts == []
            else:
                assert len(alerts) == 1
                assert alerts[0].rule_id == "SSH_BRUTEFORCE"
                assert alerts[0].severity == "high"

        # 3. Успешный вход после 5 ошибок -> SSH_COMPROMISE (critical)
        ok_attack = _make_event(
            source="ssh_auth",
            event_type="ssh_auth_success",
            src_ip="10.0.0.99",
            username="test_user",
            auth_method="password",
        )
        comp_alerts = await engine.evaluate(ok_attack)
        assert len(comp_alerts) == 1
        assert comp_alerts[0].rule_id == "SSH_COMPROMISE"
        assert comp_alerts[0].severity == "critical"

    asyncio.run(scenario())


def test_engine_web_scan_and_vuln_path(tmp_path: Path) -> None:
    """Проверяет WEB_SCAN (уникальные vs дубли) и VULN_PATH (включая URL-кодирование)."""
    engine, _ = _make_engine(tmp_path)

    async def scenario() -> None:
        # 20 раз один и тот же 404 путь -> ложного WEB_SCAN быть не должно
        for _ in range(20):
            ev = _make_event(src_ip="10.0.0.2", path="/same_404", status=404)
            assert await engine.evaluate(ev) == []

        # 15 разных 404 путей -> срабатывает WEB_SCAN
        triggered = []
        for i in range(15):
            ev = _make_event(src_ip="10.0.0.3", path=f"/scan_{i}", status=404)
            triggered.extend(await engine.evaluate(ev))
        assert len(triggered) == 1
        assert triggered[0].rule_id == "WEB_SCAN"

        # VULN_PATH: обычный путь — тихо, /.env и /%2eenv — срабатывают
        assert await engine.evaluate(_make_event(path="/index.html", status=200)) == []

        encoded_alerts = await engine.evaluate(_make_event(path="/%2eenv", status=404))
        assert len(encoded_alerts) == 1
        assert encoded_alerts[0].rule_id == "VULN_PATH"

        # Событие без IP не вызывает алертов
        assert await engine.evaluate(_make_event(src_ip=None, path="/.env")) == []

    asyncio.run(scenario())


def test_process_messages_pipeline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет полный конвейер process_messages с моками Postgres и Redis Pub/Sub."""
    engine, _ = _make_engine(tmp_path)
    published: list[tuple[str, str]] = []
    committed = False

    class FakeSession:
        async def __aenter__(self) -> "FakeSession":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def commit(self) -> None:
            nonlocal committed
            committed = True

    async def fake_create_events_batch(db: Any, events: list[EventCreate]) -> list[Any]:
        # Имитируем, что сохранилось только 1-е событие, а 2-е отброшено как дубликат
        return [SimpleNamespace(id=events[0].id)]

    async def fake_create_or_update_alert(db: Any, alert_in: AlertCreate) -> Any:
        now = datetime.now(timezone.utc)
        return SimpleNamespace(
            id=uuid4(),
            rule_id=alert_in.rule_id,
            severity=alert_in.severity,
            src_ip=alert_in.src_ip,
            title=alert_in.title,
            description=alert_in.description,
            count=1,
            event_ids=alert_in.event_ids,
            status="new",
            first_seen=now,
            last_seen=now,
            created_at=now,
        )

    async def fake_publish(channel: str, payload: str) -> int:
        published.append((channel, payload))
        return 1

    monkeypatch.setattr(worker, "AsyncSessionLocal", lambda: FakeSession())
    monkeypatch.setattr(worker, "create_events_batch", fake_create_events_batch)
    monkeypatch.setattr(worker, "create_or_update_alert", fake_create_or_update_alert)
    monkeypatch.setattr(worker.redis_client, "publish", fake_publish)

    nginx_vuln = (
        '192.168.0.5 - - [15/Nov/2026:12:00:00 +0000] '
        '"GET /.env HTTP/1.1" 404 19 "-" "curl/8.0"'
    )
    messages = [
        ("100-0", {"source": "nginx_access", "host": "target", "raw": nginx_vuln}),
        ("100-1", {"source": "nginx_access", "host": "target", "raw": nginx_vuln}),
        ("100-2", {"source": "nginx_access", "host": "target", "raw": "broken line"}),
    ]

    msg_ids = asyncio.run(worker.process_messages(messages, engine))

    assert msg_ids == ["100-0", "100-1", "100-2"]  # Все подтверждены для xack
    assert committed is True
    assert len(published) == 1  # Дубликат 100-1 не вызвал повторный алерт
    channel, raw_json = published[0]
    assert channel == worker.ALERT_CHANNEL
    alert_dict = json.loads(raw_json)
    assert alert_dict["rule_id"] == "VULN_PATH"
    assert alert_dict["src_ip"] == "192.168.0.5"