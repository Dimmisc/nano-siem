"""Выбор парсеров и пакетная обработка сырых логов."""

from typing import Callable, Dict, Optional

from pydantic import ValidationError

from app.parsing.nginx import parse_nginx_access_log, parse_nginx_error_log, parse_nginx_auto_log
from app.parsing.ssh import parse_ssh_auth_log
from app.schemas.schemas import (
    EventCreate,
    ParsedLogBatch,
    RawLogBatch,
    RawSourceType,
)

ParserFunc = Callable[[str, str, int], Optional[EventCreate]]

PARSERS: Dict[RawSourceType, ParserFunc] = {
    "nginx": parse_nginx_auto_log,
    "nginx_access": parse_nginx_access_log,
    "nginx_error": parse_nginx_error_log,
    "ssh": parse_ssh_auth_log,
    "ssh_auth": parse_ssh_auth_log,
}


def parse_log(
    line: str,
    host: str,
    source: RawSourceType,
    seq: int = 0,
) -> Optional[EventCreate]:
    """Парсит строку лога с помощью парсера для указанного типа источника.

    Args:
        line: Исходная строка лога.
        host: Имя хоста, связанное со строкой лога.
        source: Тип источника, используемый для выбора парсера.
        seq: Позиция строки в исходном пакете.

    Returns:
        Optional[EventCreate]: Распарсенное событие или None, если источник
            не поддерживается либо строку не удалось распарсить.
    """
    parser = PARSERS.get(source)
    if parser is None:
        return None
    return parser(line, host, seq)


def parse_batch(batch: RawLogBatch) -> ParsedLogBatch:
    """Парсит все строки лога в исходном пакете.

    Args:
        batch: Пакет с типом источника, именем хоста и исходными
            строками логов.

    Returns:
        ParsedLogBatch: Пакет с успешными событиями, количеством пропущенных
            строк и количеством ошибок валидации или преобразования.
    """
    result = ParsedLogBatch()

    for idx, line in enumerate(batch.logs):
        try:
            event = parse_log(line, batch.hostname, batch.source, idx)
            if event is None:
                result.skipped += 1
            else:
                result.events.append(event)
        except (ValidationError, ValueError):
            result.errors += 1

    return result
