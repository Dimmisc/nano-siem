Проверка IP-адресов
=======================

.. py:module:: app.schemas.schemas

.. py:method:: EventCreate.validate_ip(value)
   :classmethod:

   Проверяет IP-адрес при создании события.

   :param value: Строка с IPv4/IPv6 или ``None``.
   :returns: Исходный адрес или ``None``.
   :raises ValueError: Если адрес некорректен.

.. py:method:: AlertCreate.validate_ip(value)
   :classmethod:

   Проверяет IP-адрес при создании алерта.

   :param value: Строка с IPv4 или IPv6.
   :returns: Исходный адрес.
   :raises ValueError: Если адрес некорректен.
