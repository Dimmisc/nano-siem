"""Агрегатор маршрутов API версии v1."""

from fastapi import APIRouter
from app.api.v1.endpoints import ingest
from app.api.v1.endpoints import alerts
from app.api.v1.endpoints import events


api_router = APIRouter()
api_router.include_router(ingest.router, prefix="/endpoints", tags=["Ingest"])
api_router.include_router(alerts.router, prefix="/endpoints")
api_router.include_router(events.router, prefix="/endpoints")






