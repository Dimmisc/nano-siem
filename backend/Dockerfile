FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/app/.venv/bin:$PATH"

COPY pyproject.toml uv.lock* ./
RUN uv sync --no-dev --no-install-project

COPY app/ ./app/
COPY backend-entrypoint.sh /app/backend-entrypoint.sh
COPY tests/ ./tests/

EXPOSE 8000

RUN chmod +x /app/backend-entrypoint.sh

ENTRYPOINT ["/app/backend-entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]