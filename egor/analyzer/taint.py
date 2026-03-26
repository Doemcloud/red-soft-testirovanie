"""
Taint-движок. Помечает процессы, обрабатывающие данные из указанных источников.

Логика:
  - Процесс помечается при открытии файла из taint_files
  - Процесс помечается при сетевом трафике на порт из taint_ports
  - Дочерний процесс (fork/clone) наследует пометку родителя
  - Все syscalls помеченного процесса попадают в поверхность атаки
"""
import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class TaintedProcess:
    pid:         int
    name:        str
    parent_pid:  Optional[int]
    syscalls:    list[dict] = field(default_factory=list)
    files:       set[str]   = field(default_factory=set)
    connections: list[dict] = field(default_factory=list)


class TaintEngine:
    def __init__(self, taint_files: list[str], taint_ports: list[int]):
        self.taint_files = set(taint_files)
        self.taint_ports = set(taint_ports)
        self._tainted_pids: dict[int, TaintedProcess] = {}
        self._pid_names:    dict[int, str] = {}
        self._parent_map:   dict[int, int] = {}

    def process(self, events: list[dict]) -> None:
        for event in events:
            kind = event.get("kind")
            if kind == "process_start":
                self._on_process_start(event)
            elif kind == "syscall":
                self._on_syscall(event)
            elif kind == "network":
                self._on_network(event)

    def _on_process_start(self, e: dict):
        pid = e.get("pid", 0)
        cmd = e.get("cmd", "")
        self._pid_names[pid] = cmd.split()[0].split("/")[-1] if cmd else "unknown"

    def _on_syscall(self, e: dict):
        pid  = e.get("pid", 0)
        name = e.get("name", "")
        args = e.get("args", "")
        ret  = e.get("ret", 0)

        if name in ("fork", "clone") and ret > 0:
            self._parent_map[ret] = pid
            if pid in self._tainted_pids:
                self._tainted_pids[ret] = TaintedProcess(
                    pid=ret, name=self._pid_names.get(ret, "unknown"), parent_pid=pid)

        if name in ("open", "openat") and ret >= 0:
            filename = self._extract_filename(args)
            if filename and self._is_taint_file(filename):
                self._mark_pid(pid, filename=filename)

        if pid in self._tainted_pids:
            self._tainted_pids[pid].syscalls.append({"name": name, "args": args[:128], "ret": ret})
            if name in ("open", "openat", "read", "write") and ret >= 0:
                fname = self._extract_filename(args)
                if fname:
                    self._tainted_pids[pid].files.add(fname)

    def _on_network(self, e: dict):
        dport = e.get("dport", 0)
        sport = e.get("sport", 0)
        if dport in self.taint_ports or sport in self.taint_ports:
            for pid in list(self._pid_names.keys()):
                if pid not in self._tainted_pids:
                    self._mark_pid(pid)
                self._tainted_pids[pid].connections.append({
                    "src": e.get("src"), "sport": sport,
                    "dst": e.get("dst"), "dport": dport,
                    "proto": e.get("proto"),
                })

    def _mark_pid(self, pid: int, filename: str = ""):
        if pid not in self._tainted_pids:
            self._tainted_pids[pid] = TaintedProcess(
                pid=pid, name=self._pid_names.get(pid, "unknown"),
                parent_pid=self._parent_map.get(pid))
        if filename:
            self._tainted_pids[pid].files.add(filename)

    def _is_taint_file(self, filename: str) -> bool:
        return any(tf in filename for tf in self.taint_files)

    @staticmethod
    def _extract_filename(args: str) -> str:
        m = re.search(r'"([^"]+)"', args)
        return m.group(1) if m else ""

    def get_attack_surface(self) -> list[dict]:
        result = []
        for proc in self._tainted_pids.values():
            counts: dict[str, int] = {}
            for s in proc.syscalls:
                counts[s["name"]] = counts.get(s["name"], 0) + 1
            top = sorted([{"name": k, "count": v} for k, v in counts.items()],
                         key=lambda x: x["count"], reverse=True)[:10]
            result.append({
                "pid": proc.pid, "name": proc.name, "parent_pid": proc.parent_pid,
                "syscall_count": len(proc.syscalls),
                "unique_files": list(proc.files),
                "connections": proc.connections,
                "top_syscalls": top,
            })
        return result
