Работа с событиями
======================

.. py:module:: app.crud.crud_event

.. py:function:: create_event(db, event_in)
   :async:

   Добавляет событие в БД. Повторная запись с тем же ``dedup_key``
   не создаётся.

   :param db: Асинхронная сессия SQLAlchemy.
   :param event_in: Данные события ``EventCreate``.
   :returns: Созданный ``Event`` или ``None``, если событие уже существует.

.. py:function:: get_events(db, source=None, src_ip=None, limit=50, offset=0)
   :async:

   Получает события, начиная с самых новых. При одинаковом времени
   сортирует их по идентификатору по убыванию.

   :param db: Асинхронная сессия SQLAlchemy.
   :param source: Фильтр по источнику; ``None`` отключает фильтр.
   :param src_ip: Фильтр по IP-адресу; ``None`` отключает фильтр.
   :param limit: Максимальное количество событий.
   :param offset: Количество пропускаемых записей.
   :returns: Список объектов ``Event``.

.. py:function:: get_events_by_ids(db, event_ids)
   :async:

   Получает существующие события по идентификаторам без повторов.
   Результат отсортирован по идентификатору по возрастанию.

   :param db: Асинхронная сессия SQLAlchemy.
   :param event_ids: Список UUID событий.
   :returns: Список найденных ``Event``; при пустом входном списке — ``[]``.

Функции не выполняют ``commit``; транзакцией управляет вызывающий код.
