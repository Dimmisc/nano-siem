FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl perl sqlmap hydra libxml-writer-perl

WORKDIR /app
COPY . .
RUN chmod +x attacker.sh

CMD ["/app/attacker.sh"]
