"""Построение графов: дерево процессов, граф вызовов, сводки по сети и syscalls."""
from collections import defaultdict


def build_process_graph(events: list[dict]) -> dict:
    nodes: dict[int, dict] = {}
    parent_map: dict[int, int] = {}

    for e in events:
        kind = e.get("kind")
        pid  = e.get("pid", 0)

        if kind == "process_start":
            cmd = e.get("cmd", "")
            name = cmd.split()[0].split("/")[-1] if cmd else "unknown"
            nodes[pid] = {"pid": pid, "name": name, "tainted": False, "children": []}
        elif kind == "syscall" and e.get("name") in ("fork", "clone") and e.get("ret", 0) > 0:
            child = e["ret"]
            parent_map[child] = pid
            if child not in nodes:
                nodes[child] = {"pid": child, "name": "unknown", "tainted": False, "children": []}

    roots = []
    for pid, node in nodes.items():
        ppid = parent_map.get(pid)
        if ppid and ppid in nodes:
            nodes[ppid]["children"].append(node)
        else:
            roots.append(node)

    return {"roots": roots, "total": len(nodes)}


def build_call_graph(events: list[dict], tainted_pids: set[int]) -> list[dict]:
    """Граф переходов между syscalls для помеченных процессов."""
    sequences: dict[int, list[tuple[str, str]]] = defaultdict(list)
    last_syscall: dict[int, str] = {}

    for e in events:
        if e.get("kind") != "syscall":
            continue
        pid = e.get("pid", 0)
        name = e.get("name", "")
        if pid not in tainted_pids:
            continue
        if pid in last_syscall:
            sequences[pid].append((last_syscall[pid], name))
        last_syscall[pid] = name

    result = []
    for pid, seq in sequences.items():
        edge_counts: dict[tuple[str, str], int] = defaultdict(int)
        for pair in seq:
            edge_counts[pair] += 1
        result.append({
            "pid": pid,
            "edges": [{"from": f, "to": t, "count": c}
                      for (f, t), c in sorted(edge_counts.items(), key=lambda x: -x[1])[:50]],
        })
    return result


def build_network_summary(events: list[dict]) -> list[dict]:
    conns: dict[str, dict] = {}
    for e in events:
        if e.get("kind") != "network":
            continue
        key = f"{e.get('src')}:{e.get('sport')}->{e.get('dst')}:{e.get('dport')}"
        if key not in conns:
            conns[key] = {
                "src": e.get("src"), "sport": e.get("sport"),
                "dst": e.get("dst"), "dport": e.get("dport"),
                "proto": e.get("proto"), "count": 0,
            }
        conns[key]["count"] += 1
    return list(conns.values())


def build_syscall_summary(events: list[dict]) -> list[dict]:
    pid_syscalls: dict[int, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for e in events:
        if e.get("kind") != "syscall":
            continue
        pid_syscalls[e["pid"]][e["name"]] += 1

    return [
        {"pid": pid, "syscalls": sorted(
            [{"name": k, "count": v} for k, v in counts.items()],
            key=lambda x: -x["count"])[:20]}
        for pid, counts in pid_syscalls.items()
    ]
