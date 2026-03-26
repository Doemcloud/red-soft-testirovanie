"""Управление сессиями анализа. Сессия = один запуск ВМ с исследуемым ПО."""
import uuid
import os
import asyncio
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from pydantic import BaseModel
import aiosqlite
import httpx

from core.db import get_db
from core import qemu, collector

router = APIRouter(prefix="/sessions", tags=["sessions"])

OLGA_URL   = os.environ.get("OLGA_URL",   "http://localhost:8080")
EGOR_URL   = os.environ.get("EGOR_URL",   "http://egor:8001")
AGENT_PATH = os.environ.get("AGENT_PATH", "/app/agent/agent.py")
SSH_PORT   = int(os.environ.get("SSH_PORT", "2222"))


class SessionCreate(BaseModel):
    name:        str
    image_path:  str
    target_cmd:  list[str]
    taint_input: list[str] = []
    ram:         str = "2G"


@router.post("/")
async def create_session(body: SessionCreate, db: aiosqlite.Connection = Depends(get_db)):
    session_id = str(uuid.uuid4())
    await db.execute(
        """INSERT INTO sessions (id, name, image_path, target_cmd, taint_input, ram, status)
           VALUES (?,?,?,?,?,?,?)""",
        (session_id, body.name, body.image_path,
         " ".join(body.target_cmd), ";".join(body.taint_input), body.ram, "created"),
    )
    await db.commit()
    return {"session_id": session_id}


@router.post("/{session_id}/start")
async def start_session(session_id: str, background_tasks: BackgroundTasks,
                        db: aiosqlite.Connection = Depends(get_db)):
    row = await _get_session(session_id, db)
    await db.execute("UPDATE sessions SET status='starting' WHERE id=?", (session_id,))
    await db.commit()
    background_tasks.add_task(_run_session, session_id, row, db)
    return {"status": "starting", "session_id": session_id}


@router.post("/{session_id}/stop")
async def stop_session(session_id: str, db: aiosqlite.Connection = Depends(get_db)):
    row = await _get_session(session_id, db)
    await qemu.stop_vm(session_id)
    await db.execute("UPDATE sessions SET status='analyzing' WHERE id=?", (session_id,))
    await db.commit()

    taint_input = (row["taint_input"] or "").split(";")
    taint_files = [t for t in taint_input if t and not t.isdigit()]
    taint_ports = [int(t) for t in taint_input if t.isdigit()]

    events = await collector.get_events(session_id)
    async with httpx.AsyncClient(timeout=60) as client:
        resp = await client.post(f"{EGOR_URL}/analyze", json={
            "session_id": session_id,
            "events": events,
            "taint_files": taint_files,
            "taint_ports": taint_ports,
        })
        resp.raise_for_status()

    return {"status": "analyzing", "events_count": len(events)}


@router.post("/{session_id}/snapshot")
async def take_snapshot(session_id: str, name: str,
                        db: aiosqlite.Connection = Depends(get_db)):
    await _get_session(session_id, db)
    out = await qemu.savevm(session_id, name)
    return {"snapshot": name, "output": out}


@router.get("/{session_id}/stats")
async def session_stats(session_id: str, db: aiosqlite.Connection = Depends(get_db)):
    await _get_session(session_id, db)
    return collector.session_stats(session_id)


@router.get("/{session_id}")
async def get_session(session_id: str, db: aiosqlite.Connection = Depends(get_db)):
    return dict(await _get_session(session_id, db))


@router.get("/")
async def list_sessions(db: aiosqlite.Connection = Depends(get_db)):
    async with db.execute("SELECT * FROM sessions ORDER BY created_at DESC") as cur:
        return [dict(r) for r in await cur.fetchall()]


async def _get_session(session_id: str, db: aiosqlite.Connection):
    async with db.execute("SELECT * FROM sessions WHERE id=?", (session_id,)) as cur:
        row = await cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Session not found")
    return row


async def _run_session(session_id: str, row, db: aiosqlite.Connection):
    """Фоновая задача: запуск QEMU → деплой агента → запуск strace/tcpdump."""
    try:
        vm_info = await qemu.start_vm(session_id, row["image_path"], OLGA_URL, row["ram"])
        await asyncio.sleep(15)
        await qemu.deploy_agent(session_id, AGENT_PATH, SSH_PORT)

        target_cmd = row["target_cmd"]
        ssh_cmd = [
            "ssh", "-p", str(SSH_PORT), "-o", "StrictHostKeyChecking=no",
            "root@localhost",
            f"python3 /tmp/rst_agent.py --olga {OLGA_URL} --session {session_id} -- {target_cmd}",
        ]
        await asyncio.create_subprocess_exec(*ssh_cmd)

        await db.execute("UPDATE sessions SET status='running', vm_pid=? WHERE id=?",
                         (vm_info.get("pid"), session_id))
        await db.commit()
    except Exception as e:
        await db.execute("UPDATE sessions SET status='error', error=? WHERE id=?",
                         (str(e), session_id))
        await db.commit()
