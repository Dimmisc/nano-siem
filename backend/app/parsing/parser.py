import logging
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from pydantic import ValidationError

from app.parsing.nginx import parse_nginx_access_log, parse_nginx_error_log
from app.parsing.ssh import parse_ssh_auth_log
from app.schemas.event import EventCreate, RawLogBatch, RawLogItem, SourceType, ParsedLogBatch

logger = logging.getLogger(__name__)

ParserFunc = Callable[[RawLogItem], Optional[EventCreate]]

PARSERS: Dict[SourceType, ParserFunc] = {
    "nginx_access": parse_nginx_access_log,
    "ssh_auth": parse_ssh_auth_log,
    "nginx_error": parse_nginx_error_log,
}


def parse_log(item: RawLogItem) -> Optional[EventCreate]:
    parser = PARSERS.get(item.source)
    if parser is None:
        return None
    return parser(item)


def parse_batch(batch: RawLogBatch) -> ParsedLogBatch:
    result = ParsedLogBatch()

    for item in batch.logs:
        try:
            event = parse_log(item)
            if event is None:
                result.skipped += 1
            else:
                result.events.append(event)
        except (ValidationError, ValueError) as exc:
            result.errors += 1

    return result