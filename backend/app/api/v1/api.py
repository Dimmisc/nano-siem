"""Агрегатор маршрутов API версии v1."""

from fastapi import APIRouter
from app.api.v1.endpoints import ingest

api_router = APIRouter()
api_router.include_router(
    ingest.router,
    prefix="/endpoints",
    tags=["Ingest"],
)
