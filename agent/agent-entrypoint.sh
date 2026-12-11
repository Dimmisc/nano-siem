#!/bin/sh


echo "--- Запуск автотестов для agent ---"
sleep 5
cd /app || exit 1
python -m pytest agent/tests/

PYTEST_EXIT_CODE=$?

if [ $PYTEST_EXIT_CODE -ne 0 ]; then
   echo "!!! ТЕСТЫ ПРОВАЛИЛИСЬ (Код: $PYTEST_EXIT_CODE) !!!"
   exit 0
fi

echo "--- Тесты пройдены успешно! ---"
echo "--- Запуск контейнера agent ---"
sleep 5
exec "$@"