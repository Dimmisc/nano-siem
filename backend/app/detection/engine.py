"""Движок детекции угроз на основе YAML-правил и счётчиков Redis."""

import re
from pathlib import Path
from typing import Dict, List, Literal, Optional, Pattern
from urllib.parse import unquote_plus

import yaml
from pydantic import BaseModel, Field
from redis.asyncio import Redis

from app.schemas.schemas import (
    AlertCreate,
    EventCreate,
    RuleIDType,
    SeverityType,
)


class RuleMatchConfig(BaseModel):
    """Условия фильтрации событий, к которым применяется правило.

    Attributes:
        sources (list[str] | None): Допустимые источники событий.
        source (str | None): Требуемый источник события.
        event_type (str | None): Требуемый тип события.
        statuses (list[int] | None): Допустимые HTTP-коды ответа.
    """

    sources: Optional[List[str]] = None
    source: Optional[str] = None
    event_type: Optional[str] = None
    statuses: Optional[List[int]] = None


class RuleConfig(BaseModel):
    """Схема одного правила детекции из файла YAML.

    Attributes:
        id (RuleIDType): Уникальный идентификатор правила.
        enabled (bool): Признак активного правила.
        type (Literal["threshold", "sequence", "unique_threshold",
            "regex_any"]): Тип алгоритма детекции.
        severity (SeverityType): Уровень критичности алерта.
        title (str): Заголовок алерта.
        description (str): Описание правила.
        match (RuleMatchConfig): Условия фильтрации событий.
        threshold (int): Порог срабатывания.
        window_seconds (int): Размер временного окна в секундах.
        redis_key (str | None): Пользовательский шаблон ключа Redis.
        unique_field (str | None): Поле для подсчёта уникальных значений.
        require_prior_key (str | None): Ключ счётчика предшествующих событий.
        min_prior_count (int): Минимальное число предшествующих событий.
        fields (list[str]): Поля для проверки регулярными выражениями.
        patterns (list[str]): Регулярные выражения правила.
    """

    id: RuleIDType
    enabled: bool = True
    type: Literal["threshold", "sequence", "unique_threshold", "regex_any"]
    severity: SeverityType = "medium"
    title: str
    description: str
    match: RuleMatchConfig = Field(default_factory=RuleMatchConfig)

    threshold: int = 1
    window_seconds: int = 60
    redis_key: Optional[str] = None
    unique_field: Optional[str] = None

    require_prior_key: Optional[str] = None
    min_prior_count: int = 3

    fields: List[str] = Field(default_factory=list)
    patterns: List[str] = Field(default_factory=list)


class RuleEngine:
    """Проверяет нормализованные события по YAML-правилам.

    Attributes:
        redis (Redis): Клиент Redis для хранения счётчиков.
        rules (list[RuleConfig]): Активные правила детекции.
    """

    def __init__(self, rules_path: str, redis: Redis) -> None:
        """Инициализирует движок и компилирует регулярные выражения.

        Args:
            rules_path (str): Путь к YAML-файлу с правилами.
            redis (Redis): Асинхронный клиент Redis.

        Raises:
            OSError: Если файл правил недоступен для чтения.
            yaml.YAMLError: Если YAML-файл содержит синтаксическую ошибку.
            ValidationError: Если структура правила не соответствует схеме.
        """
        self.redis = redis
        self.rules: List[RuleConfig] = []
        self._compiled: Dict[str, List[Pattern[str]]] = {}

        with open(Path(rules_path), "r", encoding="utf-8") as file:
            raw_config = yaml.safe_load(file) or {}

        for raw_rule in raw_config.get("rules", []):
            rule = RuleConfig.model_validate(raw_rule)
            if not rule.enabled:
                continue
            self.rules.append(rule)
            if rule.patterns:
                self._compiled[rule.id] = [re.compile(p) for p in rule.patterns]

    def _matches_filter(self, event: EventCreate, match_cfg: RuleMatchConfig) -> bool:
        """Проверяет соответствие события фильтрам правила.

        Args:
            event (EventCreate): Нормализованное событие.
            match_cfg (RuleMatchConfig): Настройки фильтрации.

        Returns:
            bool: True, если событие проходит все фильтры.
        """
        if match_cfg.source is not None and event.source != match_cfg.source:
            return False
        if (
            match_cfg.event_type is not None
            and event.event_type != match_cfg.event_type
        ):
            return False
        if match_cfg.statuses is not None and event.status not in match_cfg.statuses:
            return False
        if match_cfg.sources is not None and event.source not in match_cfg.sources:
            return False
        return True

    async def evaluate(self, event: EventCreate) -> List[AlertCreate]:
        """Проверяет событие по всем активным правилам.

        Args:
            event (EventCreate): Нормализованное событие для проверки.

        Returns:
            List[AlertCreate]: Список сработавших правил детекции.
        """
        alerts: List[AlertCreate] = []

        if not event.src_ip:
            return alerts

        src_ip = event.src_ip

        for rule in self.rules:
            if not self._matches_filter(event, rule.match):
                continue

            triggered_detail: Optional[str] = None

            match rule.type:
                case "threshold":
                    key_tpl = rule.redis_key or f"rule:{rule.id}:{{src_ip}}"
                    key = key_tpl.format(src_ip=src_ip)
                    count = int(await self.redis.incr(key))
                    if count == 1:
                        await self.redis.expire(key, rule.window_seconds)
                    if count % rule.threshold == 0:
                        triggered_detail = (
                            f"Попыток: {count} за {rule.window_seconds}с "
                            f"(user={event.username or '—'})"
                        )

                case "sequence":
                    if rule.require_prior_key:
                        prior_key = rule.require_prior_key.format(src_ip=src_ip)
                        prior_raw = await self.redis.get(prior_key)
                        prior_count = int(prior_raw) if prior_raw else 0
                        if prior_count >= rule.min_prior_count:
                            triggered_detail = (
                                f"Успешный вход (user={event.username or '—'}, "
                                f"method={event.auth_method or '—'}) "
                                f"после {prior_count} неудачных попыток"
                            )

                case "unique_threshold":
                    if rule.unique_field:
                        val = getattr(event, rule.unique_field, None)
                        if val:
                            key_tpl = rule.redis_key or f"scan:{rule.id}:{{src_ip}}"
                            key = key_tpl.format(src_ip=src_ip)
                            await self.redis.sadd(key, str(val))
                            if await self.redis.ttl(key) == -1:
                                await self.redis.expire(key, rule.window_seconds)
                            unique_count = int(await self.redis.scard(key))
                            if unique_count == rule.threshold:
                                triggered_detail = (
                                    f"Уникальных значений "
                                    f"({rule.unique_field}): {unique_count} "
                                    f"за {rule.window_seconds}с"
                                )

                case "regex_any":
                    compiled_patterns = self._compiled.get(rule.id, [])
                    for field_name in rule.fields:
                        raw_val = getattr(event, field_name, None)
                        if not raw_val:
                            continue
                        decoded_val = unquote_plus(str(raw_val))
                        for pattern in compiled_patterns:
                            if pattern.search(decoded_val):
                                triggered_detail = (
                                    f"Совпадение в {field_name}: {decoded_val[:120]}"
                                )
                                break
                        if triggered_detail:
                            break

            if triggered_detail is not None:
                alerts.append(
                    AlertCreate(
                        rule_id=rule.id,
                        severity=rule.severity,
                        src_ip=src_ip,
                        title=rule.title,
                        description=f"{rule.description}. {triggered_detail}",
                        event_ids=[event.id],
                    )
                )

        return alerts
