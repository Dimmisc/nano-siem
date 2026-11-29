import os
from fastapi import APIRouter, Header, HTTPException
from app.db.schemas import RawLogBatch
from app.redis_client import RAW_LOGS_STREAM, redis_client

router = APIRouter()

AGENT_TOKEN = os.getenv("AGENT_TOKEN", "web_agent1")

SOURCE_MAP = {
    "nginx": "nginx_access",
    "nginx_access": "nginx_access",
    "nginx_error": "nginx_error",
    "ssh": "ssh_auth",
    "ssh_auth": "ssh_auth",
}


@router.post("/log_ingest")
async def ingest_logs(
    payload: RawLogBatch,
    x_agent_token: str | None = Header(default=None),
):
    if x_agent_token != AGENT_TOKEN:
        raise HTTPException(status_code=401, detail="Invalid X-Agent-Token")

    if not payload.logs:
        return {"status": "ok", "accepted": 0}

    normalized_source = SOURCE_MAP[payload.source]

    async with redis_client.pipeline(transaction=False) as pipe:
        for raw_line in payload.logs:
            if raw_line.strip():
                pipe.xadd(
                    RAW_LOGS_STREAM,
                    {
                        "source": normalized_source,
                        "host": payload.hostname,
                        "raw": raw_line[:4096],
                    },
                )
        await pipe.execute()

    return {"status": "ok", "accepted": len(payload.logs)}
