#!/usr/bin/env python3
"""
РСТ Агент — запускается внутри гостевой ВМ.
Запускает целевой процесс под strace + tcpdump, парсит вывод, отправляет в Ольгу.

Запуск:
  python3 agent.py --olga http://10.0.2.2:8080 --session <id> -- /path/to/binary [args]
"""

import argparse
import asyncio
import json
import re
import sys
import time
from typing import Optional
import urllib.request

BATCH_SIZE     = 64
FLUSH_INTERVAL = 2.0
OLGA_ENDPOINT  = "/internal/agent_events"

_RE_SYSCALL = re.compile(
    r'^(?P<pid>\d+)\s+(?P<name>\w+)\((?P<args>.*)\)\s+=\s+(?P<ret>-?\d+)')

_RE_PACKET = re.compile(
    r'(?P<time>[\d:.]+)\s+IP\s+(?P<src>[\d.]+)\.(?P<sport>\d+)\s+>\s+'
    r'(?P<dst>[\d.]+)\.(?P<dport>\d+):\s+(?P<proto>\w+)')

_INTERESTING = {
    "openat", "open", "read", "write", "close", "unlink", "rename",
    "stat", "lstat", "fstat", "mmap", "mprotect",
    "socket", "connect", "bind", "listen", "accept", "accept4",
    "send", "sendto", "recv", "recvfrom", "sendmsg", "recvmsg",
    "execve", "fork", "clone", "exit", "exit_group", "kill",
    "brk", "munmap",
}


def make_event(kind: str, **kwargs) -> dict:
    return {"kind": kind, "ts": time.monotonic(), **kwargs}


def parse_strace_line(line: str) -> Optional[dict]:
    m = _RE_SYSCALL.match(line.strip())
    if not m:
        return None
    name = m.group("name")
    if name not in _INTERESTING:
        return None
    return make_event("syscall", pid=int(m.group("pid")), name=name,
                      args=m.group("args")[:256], ret=int(m.group("ret")))


def parse_tcpdump_line(line: str) -> Optional[dict]:
    m = _RE_PACKET.match(line.strip())
    if not m:
        return None
    return make_event("network", src=m.group("src"), sport=int(m.group("sport")),
                      dst=m.group("dst"), dport=int(m.group("dport")),
                      proto=m.group("proto"))


class OlgaSender:
    def __init__(self, olga_url: str, session_id: str):
        self.url = olga_url.rstrip("/") + OLGA_ENDPOINT
        self.session_id = session_id
        self._batch: list[dict] = []

    def add(self, event: dict):
        self._batch.append(event)
        if len(self._batch) >= BATCH_SIZE:
            self.flush()

    def flush(self):
        if not self._batch:
            return
        payload = json.dumps({"session": self.session_id, "events": self._batch}).encode()
        self._batch = []
        try:
            req = urllib.request.Request(self.url, data=payload,
                                         headers={"Content-Type": "application/json"}, method="POST")
            urllib.request.urlopen(req, timeout=5)
        except Exception as e:
            print(f"[agent] send error: {e}", file=sys.stderr)


async def read_stream(stream, parser, sender):
    while True:
        try:
            line = await stream.readline()
        except Exception:
            break
        if not line:
            break
        event = parser(line.decode(errors="replace"))
        if event:
            sender.add(event)


async def periodic_flush(sender, interval):
    while True:
        await asyncio.sleep(interval)
        sender.flush()


async def run(target_cmd: list[str], olga_url: str, session_id: str):
    sender = OlgaSender(olga_url, session_id)

    strace_proc = await asyncio.create_subprocess_exec(
        "strace", "-f", "-e", "trace=" + ",".join(_INTERESTING),
        "-s", "256", "-tt", *target_cmd,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)

    tcpdump_proc = await asyncio.create_subprocess_exec(
        "tcpdump", "-l", "-n", "-i", "any",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)

    sender.add(make_event("process_start", pid=strace_proc.pid, cmd=" ".join(target_cmd)))

    await asyncio.gather(
        read_stream(strace_proc.stderr, parse_strace_line, sender),
        read_stream(tcpdump_proc.stdout, parse_tcpdump_line, sender),
        periodic_flush(sender, FLUSH_INTERVAL))

    tcpdump_proc.terminate()
    sender.add(make_event("process_end", pid=strace_proc.pid))
    sender.flush()


def main():
    parser = argparse.ArgumentParser(description="РСТ Агент")
    parser.add_argument("--olga", required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("target", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    if not args.target:
        parser.error("Укажите целевую команду")

    target = [t for t in args.target if t != "--"]
    asyncio.run(run(target, args.olga, args.session))


if __name__ == "__main__":
    main()
