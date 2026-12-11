#!/bin/sh


echo "--- Запуск автотестов для  backend---"
sleep 5
uv run python -m pytest tests/

PYTEST_EXIT_CODE=$?

if [ $PYTEST_EXIT_CODE -ne 0 ]; then
   echo "!!! ТЕСТЫ ПРОВАЛИЛИСЬ (Код: $PYTEST_EXIT_CODE) !!!"
   exit 0
fi

echo "--- Тесты пройдены успешно! ---"
echo "--- Запуск контейнеров soc-api и soc-worker ---"
sleep 5
exec "$@"