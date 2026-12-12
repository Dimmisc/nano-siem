"""Фоновый воркер обработки сырых логов из Redis Stream и детекции угроз."""

import asyncio
import os
from typing import Any, cast

from pydantic import ValidationError
from redis.exceptions import ResponseError
from redis.exceptions import TimeoutError as RedisTimeoutError

from app.core.redis_client import ALERT_CHANNEL, RAW_LOGS_STREAM, redis_client
from app.crud.crud_alert import create_or_update_alert
from app.crud.crud_event import create_events_batch
from app.db.base import AsyncSessionLocal
from app.detection.engine import RuleEngine
from app.parsing.parser import parse_log
from app.schemas.schemas import AlertResponse, EventCreate, RawSourceType

CONSUMER_GROUP = "soc_workers"
CONSUMER_NAME = os.getenv("HOSTNAME", "worker-1")
RULES_PATH = os.getenv("RULES_PATH", "rules.yml")


def _extract_messages(response: Any) -> list[tuple[str, dict[str, str]]]:
    """Извлекает сообщения из ответа Redis в форматах RESP2 и RESP3.

    Args:
        response (Any): Ответ метода Redis ``xreadgroup``.

    Returns:
        list[tuple[str, dict[str, str]]]: Пары идентификаторов и полей
            сообщений.
    """
    result: list[tuple[str, dict[str, str]]] = []

    if isinstance(response, dict):
        batches = response.values()
    else:
        batches = [entries for _, entries in response]

    for entries in batches:
        for item in entries:
            if isinstance(item, list):
                for msg_id, fields in item:
                    result.append((str(msg_id), dict(fields)))
            else:
                msg_id, fields = item
                result.append((str(msg_id), dict(fields)))

    return result


async def ensure_consumer_group() -> None:
    """Создаёт группу потребителей Redis Stream, если она отсутствует.

    Raises:
        ResponseError: Если Redis отклоняет создание группы по иной причине,
            кроме существования группы.
    """
    try:
        await redis_client.xgroup_create(
            name=RAW_LOGS_STREAM,
            groupname=CONSUMER_GROUP,
            id="0",
            mkstream=True,
        )
    except ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise


async def process_messages(
    messages: list[tuple[str, dict[str, str]]],
    engine: RuleEngine,
) -> list[str]:
    """Парсит сообщения, сохраняет события и запускает детектор.

    Для событий с обнаруженной SQL-инъекцией тип сохранённого события
    обновляется до ``sqli`` перед фиксацией транзакции.

    Args:
        messages (list[tuple[str, dict[str, str]]]): Сообщения Redis Stream.
        engine (RuleEngine): Движок проверки правил детекции.

    Returns:
        list[str]: Идентификаторы обработанных сообщений.
    """
    msg_ids: list[str] = []
    events: list[EventCreate] = []

    for idx, (msg_id, fields) in enumerate(messages):
        msg_ids.append(msg_id)
        raw_line = fields.get("raw", "")
        host = fields.get("host", "target")
        source = cast(RawSourceType, fields.get("source", ""))

        try:
            event = parse_log(line=raw_line, host=host, source=source, seq=idx)
            if event is not None:
                events.append(event)
        except (ValidationError, ValueError):
            continue

    if not events:
        return msg_ids

    async with AsyncSessionLocal() as db:
        saved_orms = await create_events_batch(db, events)
        saved_by_id = {str(ev.id): ev for ev in saved_orms}

        for event in events:
            orm_event = saved_by_id.get(str(event.id))
            if orm_event is None:
                continue

            alerts = await engine.evaluate(event)
            for alert_data in alerts:
                if alert_data.rule_id == "SQLI":
                    setattr(orm_event, "event_type", "sqli")
                saved_alert = await create_or_update_alert(db, alert_data)
                await db.commit()
                alert_json = AlertResponse.model_validate(saved_alert).model_dump_json()
                await redis_client.publish(ALERT_CHANNEL, alert_json)

    return msg_ids


async def main() -> None:
    """Читает и обрабатывает события из Redis Stream."""
    await ensure_consumer_group()
    engine = RuleEngine(RULES_PATH, redis_client)

    try:
        while True:
            try:
                response = await redis_client.xreadgroup(
                    groupname=CONSUMER_GROUP,
                    consumername=CONSUMER_NAME,
                    streams={RAW_LOGS_STREAM: ">"},
                    count=100,
                    block=5000,
                )
            except RedisTimeoutError:
                continue

            if not response:
                continue

            messages = _extract_messages(response)

            if not messages:
                continue

            msg_ids = await process_messages(messages, engine)
            if msg_ids:
                await redis_client.xack(RAW_LOGS_STREAM, CONSUMER_GROUP, *msg_ids)
    finally:
        await redis_client.aclose()


if __name__ == "__main__":
    asyncio.run(main())
