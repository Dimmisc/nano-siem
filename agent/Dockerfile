FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir requests==2.34.2

COPY agent.py /app/agent.py

CMD ["python", "/app/agent.py"]
