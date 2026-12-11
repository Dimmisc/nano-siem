#!/bin/sh


echo "--- Запуск автотестов для target ---"
sleep 5
cd /app
uv run python -m pytest tests/

PYTEST_EXIT_CODE=$?

if [ $PYTEST_EXIT_CODE -ne 0 ]; then
   echo "!!! ТЕСТЫ ПРОВАЛИЛИСЬ (Код: $PYTEST_EXIT_CODE) !!!"
   exit 0
fi

echo "--- Тесты пройдены успешно! ---"
echo "--- Запуск контейнера target ---"
sleep 5
exec "$@"