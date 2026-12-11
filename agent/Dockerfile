FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir requests==2.34.2 pytest

COPY . /app/agent

RUN chmod +x /app/agent/agent-entrypoint.sh

ENTRYPOINT ["/app/agent/agent-entrypoint.sh"]
CMD ["python", "/app/agent/agent.py"]
