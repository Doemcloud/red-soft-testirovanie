"""
CRUD сценариев. Сценарий — шаблон анализа: что запускать, что помечать, какие шаги.
Из одного сценария можно создать множество сессий на разных образах.
"""
import uuid
import json
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
import aiosqlite

from core.db import get_db

router = APIRouter(prefix="/scenarios", tags=["scenarios"])


class ScenarioStep(BaseModel):
    action: str          # "shell" | "http" | "file_write" | "wait"
    params: dict = {}
    description: str = ""


class ScenarioCreate(BaseModel):
    name:        str
    description: str = ""
    target_cmd:  list[str]
    taint_files: list[str] = []
    taint_ports: list[int] = []
    steps:       list[ScenarioStep] = []


class ScenarioUpdate(BaseModel):
    name:        str | None = None
    description: str | None = None
    target_cmd:  list[str] | None = None
    taint_files: list[str] | None = None
    taint_ports: list[int] | None = None
    steps:       list[ScenarioStep] | None = None


@router.post("/")
async def create_scenario(body: ScenarioCreate,
                          db: aiosqlite.Connection = Depends(get_db)):
    scenario_id = str(uuid.uuid4())
    steps_json = json.dumps([s.model_dump() for s in body.steps], ensure_ascii=False)
    await db.execute(
        """INSERT INTO scenarios (id, name, description, target_cmd, taint_files, taint_ports, steps)
           VALUES (?,?,?,?,?,?,?)""",
        (scenario_id, body.name, body.description,
         " ".join(body.target_cmd),
         ";".join(body.taint_files),
         ";".join(str(p) for p in body.taint_ports),
         steps_json),
    )
    await db.commit()
    return {"scenario_id": scenario_id}


@router.get("/")
async def list_scenarios(db: aiosqlite.Connection = Depends(get_db)):
    async with db.execute("SELECT * FROM scenarios ORDER BY created_at DESC") as cur:
        return [_format(r) for r in await cur.fetchall()]


@router.get("/{scenario_id}")
async def get_scenario(scenario_id: str, db: aiosqlite.Connection = Depends(get_db)):
    return _format(await _get(scenario_id, db))


@router.put("/{scenario_id}")
async def update_scenario(scenario_id: str, body: ScenarioUpdate,
                          db: aiosqlite.Connection = Depends(get_db)):
    existing = await _get(scenario_id, db)
    updates = {}
    if body.name is not None:        updates["name"] = body.name
    if body.description is not None: updates["description"] = body.description
    if body.target_cmd is not None:  updates["target_cmd"] = " ".join(body.target_cmd)
    if body.taint_files is not None: updates["taint_files"] = ";".join(body.taint_files)
    if body.taint_ports is not None: updates["taint_ports"] = ";".join(str(p) for p in body.taint_ports)
    if body.steps is not None:
        updates["steps"] = json.dumps([s.model_dump() for s in body.steps], ensure_ascii=False)
    if not updates:
        return _format(existing)

    set_clause = ", ".join(f"{k}=?" for k in updates)
    values = list(updates.values()) + [scenario_id]
    await db.execute(f"UPDATE scenarios SET {set_clause} WHERE id=?", values)
    await db.commit()
    return await get_scenario(scenario_id, db)


@router.delete("/{scenario_id}")
async def delete_scenario(scenario_id: str, db: aiosqlite.Connection = Depends(get_db)):
    await _get(scenario_id, db)
    await db.execute("DELETE FROM scenarios WHERE id=?", (scenario_id,))
    await db.commit()
    return {"deleted": scenario_id}


@router.post("/{scenario_id}/run")
async def run_scenario(scenario_id: str, image_path: str, ram: str = "2G",
                       db: aiosqlite.Connection = Depends(get_db)):
    """Создать сессию на основе сценария."""
    row = await _get(scenario_id, db)
    taint_parts = []
    if row["taint_files"]: taint_parts.extend(row["taint_files"].split(";"))
    if row["taint_ports"]: taint_parts.extend(row["taint_ports"].split(";"))

    session_id = str(uuid.uuid4())
    await db.execute(
        """INSERT INTO sessions (id, scenario_id, name, image_path, target_cmd, taint_input, ram, status)
           VALUES (?,?,?,?,?,?,?,?)""",
        (session_id, scenario_id, f"{row['name']}_{session_id[:8]}",
         image_path, row["target_cmd"], ";".join(taint_parts), ram, "created"),
    )
    await db.commit()
    return {"session_id": session_id, "scenario_id": scenario_id}


async def _get(scenario_id: str, db: aiosqlite.Connection):
    async with db.execute("SELECT * FROM scenarios WHERE id=?", (scenario_id,)) as cur:
        row = await cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Scenario not found")
    return row


def _format(row) -> dict:
    d = dict(row)
    d["target_cmd"] = d["target_cmd"].split() if d["target_cmd"] else []
    d["taint_files"] = d["taint_files"].split(";") if d["taint_files"] else []
    d["taint_ports"] = [int(p) for p in d["taint_ports"].split(";") if p] if d["taint_ports"] else []
    d["steps"] = json.loads(d["steps"]) if d["steps"] else []
    return d
