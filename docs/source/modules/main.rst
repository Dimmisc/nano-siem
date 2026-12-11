Приложение
==============

.. py:module:: app.main

.. py:function:: init_db()
   :async:

   Проверяет наличие базы PostgreSQL и создаёт её при необходимости.
   Затем создаёт отсутствующие таблицы.

   :returns: ``None``.
   :raises asyncpg.PostgresError: При ошибке работы с PostgreSQL.

.. py:function:: lifespan(app)
   :async:

   Управляет запуском и завершением приложения. При запуске вызывает
   ``init_db()``, при штатном завершении закрывает Redis и движок БД.

   :param app: Приложение FastAPI.
   :returns: Асинхронный контекстный менеджер жизненного цикла приложения.

.. py:function:: health_check()
   :async:

   Обрабатывает ``GET /health``. Не проверяет соединения с БД и Redis.

   :returns: Словарь ``{"status": "ok"}``.
