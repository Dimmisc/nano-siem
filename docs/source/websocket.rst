WebSocket-уведомления
=====================

Модуль обеспечивает доставку уведомлений
о событиях безопасности клиентам Nano-SIEM.

Управление подключениями
------------------------

.. autoclass:: app.main.ConnectionManager
   :members: connect, disconnect, send_alert, broadcast

Валидация уведомлений
---------------------

.. autofunction:: app.main.validate_alert

Получение уведомлений из Redis
------------------------------

.. autofunction:: app.main.redis_alert_listener

WebSocket-эндпоинт
------------------

.. autofunction:: app.main.websocket_alerts
