import aiosqlite
import os
from typing import AsyncGenerator

DB_PATH = os.environ.get("DB_PATH", "/data/rst.db")


async def get_db() -> AsyncGenerator[aiosqlite.Connection, None]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        yield db


async def init_db():
    async with aiosqlite.connect(DB_PATH) as db:
        await db.executescript("""
            CREATE TABLE IF NOT EXISTS scenarios (
                id          TEXT PRIMARY KEY,
                name        TEXT NOT NULL,
                description TEXT,
                target_cmd  TEXT NOT NULL,
                taint_files TEXT,
                taint_ports TEXT,
                steps       TEXT,
                created_at  TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS sessions (
                id          TEXT PRIMARY KEY,
                scenario_id TEXT REFERENCES scenarios(id),
                name        TEXT NOT NULL,
                image_path  TEXT NOT NULL,
                target_cmd  TEXT NOT NULL,
                taint_input TEXT,
                ram         TEXT NOT NULL DEFAULT '2G',
                status      TEXT NOT NULL DEFAULT 'created',
                vm_pid      INTEGER,
                error       TEXT,
                created_at  TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS analysis_results (
                id          TEXT PRIMARY KEY,
                session_id  TEXT NOT NULL REFERENCES sessions(id),
                result_type TEXT NOT NULL,
                data        TEXT NOT NULL,
                created_at  TEXT NOT NULL DEFAULT (datetime('now'))
            );
        """)
        await db.commit()
