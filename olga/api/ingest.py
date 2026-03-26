"""Приём сырых событий от TCG-плагина (Алексей) и агента внутри ВМ."""
from fastapi import APIRouter
from pydantic import BaseModel
from typing import Any

from core.collector import append_events

router = APIRouter(prefix="/internal", tags=["internal"])


class EventBatch(BaseModel):
    session: str
    events:  list[dict[str, Any]]


@router.post("/tcg_events")
async def receive_tcg_events(batch: EventBatch):
    await append_events(batch.session, batch.events)
    return {"ok": True, "count": len(batch.events)}


@router.post("/agent_events")
async def receive_agent_events(batch: EventBatch):
    await append_events(batch.session, batch.events)
    return {"ok": True, "count": len(batch.events)}
