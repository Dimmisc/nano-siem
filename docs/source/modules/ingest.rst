Приём логов
===============

.. py:module:: app.api.v1.endpoints.ingest

.. py:function:: normalize_source(source)

   Приводит название источника к формату приложения:
   ``nginx`` — к ``nginx_access``, ``ssh`` — к ``ssh_auth``.
   Значения ``nginx_access``, ``nginx_error`` и ``ssh_auth``
   возвращаются без изменения.

   :param source: Название источника логов.
   :returns: Нормализованное название источника.
   :raises ValueError: Если источник не поддерживается.

.. py:function:: ingest_logs(payload, x_agent_token=Header(default=None))
   :async:

   Обрабатывает ``POST /api/v1/endpoints/log_ingest``.
   Проверяет токен агента и отправляет непустые строки логов
   в Redis Stream ``soc:raw_logs``.

   :param payload: Пакет логов ``RawLogBatch`` с хостом, источником
       и списком строк.
   :param x_agent_token: Значение HTTP-заголовка ``X-Agent-Token``.
   :returns: Словарь со статусом и количеством принятых строк,
       например ``{"status": "ok", "accepted": 3}``.
   :raises HTTPException: Код 401 при неверном токене, 500 при
       отсутствии серверного ``AGENT_TOKEN``, 503 при ошибке Redis.
