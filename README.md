# Nano-SIEM

## Frontend и WebSocket

### Используемые технологии

- React, TypeScript, Vite.
- FastAPI, Python, asyncio.
- REST API, WebSocket, Redis.
- Pytest, Vitest.

### Функциональность

- Отображение статистики событий безопасности.
- Поиск и фильтрация событий.
- Просмотр и подтверждение предупреждений.
- Постраничная загрузка событий.
- Получение уведомлений в реальном времени.
- Проверка входящих уведомлений.
- Обработка ошибок WebSocket-соединений.

### Запуск интерфейса

При запуске проекта через Docker Compose интерфейс доступен
по адресу http://127.0.0.1:3000.

### Тестирование

Проверка WebSocket из каталога backend:

```bash
uv run --locked pytest tests/test_websocket.py
```

Проверка фронтенда из каталога frontend:

```bash
npm ci
npm test
npm run build
```

### Документация

Описание WebSocket находится в файле
[docs/websocket.rst](docs/websocket.rst).
Для документирования Python-кода используются Google-style docstrings.
