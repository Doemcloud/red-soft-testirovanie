"""Управление QEMU через Алексея (CLI-бинарь для QMP)."""
import asyncio
import json
import os

ALEKSEY_BIN = os.environ.get("ALEKSEY_BIN", "/usr/local/bin/aleksey")
QEMU_SOCK_DIR = os.environ.get("QEMU_SOCK_DIR", "/tmp/rst/qmp")


def _sock_path(session_id: str) -> str:
    os.makedirs(QEMU_SOCK_DIR, exist_ok=True)
    return os.path.join(QEMU_SOCK_DIR, f"{session_id}.sock")


async def _aleksey(args: list[str]) -> tuple[int, str]:
    proc = await asyncio.create_subprocess_exec(
        ALEKSEY_BIN, *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await proc.communicate()
    return proc.returncode, out.decode() + err.decode()


async def start_vm(session_id: str, image_path: str,
                   olga_url: str, ram: str = "2G") -> dict:
    sock = _sock_path(session_id)
    rc, out = await _aleksey([sock, "start", image_path, session_id, olga_url, ram])
    if rc != 0:
        raise RuntimeError(f"QEMU start failed: {out}")
    return json.loads(out.strip())


async def stop_vm(session_id: str) -> str:
    sock = _sock_path(session_id)
    _, out = await _aleksey([sock, "quit"])
    return out


async def savevm(session_id: str, snapshot: str) -> str:
    sock = _sock_path(session_id)
    _, out = await _aleksey([sock, "savevm", snapshot])
    return out


async def loadvm(session_id: str, snapshot: str) -> str:
    sock = _sock_path(session_id)
    _, out = await _aleksey([sock, "loadvm", snapshot])
    return out


async def list_snapshots(session_id: str) -> str:
    sock = _sock_path(session_id)
    _, out = await _aleksey([sock, "snapshots"])
    return out


async def guest_exec(session_id: str, path: str, args: list[str]) -> str:
    sock = _sock_path(session_id)
    _, out = await _aleksey([sock, "guest", path] + args)
    return out


async def deploy_agent(session_id: str, agent_src: str,
                       ssh_port: int = 2222,
                       ssh_user: str = "root") -> None:
    """Копирует агент в ВМ по SSH."""
    scp_cmd = [
        "scp", "-P", str(ssh_port),
        "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=30",
        agent_src,
        f"{ssh_user}@localhost:/tmp/rst_agent.py",
    ]
    proc = await asyncio.create_subprocess_exec(*scp_cmd)
    await proc.wait()
