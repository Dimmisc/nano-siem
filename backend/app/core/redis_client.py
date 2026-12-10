"""Модуль инициализации асинхронного клиента Redis."""

import os

import redis.asyncio as redis

REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
redis_client: redis.Redis = redis.from_url(REDIS_URL, decode_responses=True)

RAW_LOGS_STREAM: str = "soc:raw_logs"
ALERT_CHANNEL: str = "soc:alerts"
