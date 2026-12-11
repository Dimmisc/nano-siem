Работа с алертами
=====================

.. py:module:: app.crud.crud_alert

.. py:function:: create_or_update_alert(db, alert_in)
   :async:

   Создаёт алерт или обновляет открытый алерт с теми же ``rule_id``
   и ``src_ip``. При обновлении увеличивает счётчик и обновляет время
   последнего обнаружения. Критичность может только повышаться.
   С алертом связывается не более 50 различных событий.

   :param db: Асинхронная сессия SQLAlchemy.
   :param alert_in: Данные алерта ``AlertCreate``.
   :returns: Созданный или обновлённый ``Alert`` со связанными событиями.
   :raises UnknownEventIDs: Если переданные события отсутствуют в БД.

.. py:function:: get_alerts(db, status=None, severity=None, limit=100, offset=0)
   :async:

   Получает алерты со связанными событиями. Сортирует по времени
   создания и идентификатору по убыванию.

   :param db: Асинхронная сессия SQLAlchemy.
   :param status: Фильтр по статусу; ``None`` отключает фильтр.
   :param severity: Фильтр по критичности; ``None`` отключает фильтр.
   :param limit: Максимальное количество алертов.
   :param offset: Количество пропускаемых записей.
   :returns: Список объектов ``Alert``.

.. py:function:: ack_alert(db, alert_id)
   :async:

   Устанавливает алерту статус ``ack``. Временные метки и счётчик
   не изменяет.

   :param db: Асинхронная сессия SQLAlchemy.
   :param alert_id: UUID алерта.
   :returns: ``True``, если алерт найден, иначе ``False``.

Функции не выполняют ``commit``; транзакцией управляет вызывающий код.
