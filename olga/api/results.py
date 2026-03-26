"""Проксирование результатов анализа от Егора."""
from fastapi import APIRouter, Depends, HTTPException
import aiosqlite
import httpx
import os

from core.db import get_db

router = APIRouter(prefix="/sessions/{session_id}/results", tags=["results"])

EGOR_URL = os.environ.get("EGOR_URL", "http://egor:8001")

RESULT_TYPES = [
    "attack_surface", "call_graph", "process_graph",
    "syscall_summary", "network_summary", "taint_trace",
]


@router.get("/{result_type}")
async def get_result(session_id: str, result_type: str,
                     db: aiosqlite.Connection = Depends(get_db)):
    if result_type not in RESULT_TYPES:
        raise HTTPException(status_code=400, detail=f"Unknown type. Valid: {RESULT_TYPES}")

    async with db.execute("SELECT status FROM sessions WHERE id=?", (session_id,)) as cur:
        row = await cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Session not found")

    async with httpx.AsyncClient(timeout=30) as client:
        try:
            resp = await client.get(f"{EGOR_URL}/results/{session_id}/{result_type}")
        except httpx.ConnectError:
            raise HTTPException(status_code=502, detail="Egor unavailable")
        if resp.status_code == 404:
            raise HTTPException(status_code=404, detail="Results not ready. Run analysis first.")
        resp.raise_for_status()
        return resp.json()


@router.get("/")
async def list_results(session_id: str):
    return {"session_id": session_id, "available": RESULT_TYPES}
