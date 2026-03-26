#!/usr/bin/env python3
"""
Демонстрация полного цикла РСТ на уязвимом HTTP-сервере.

Генерирует реалистичный поток событий (как от агента и TCG-плагина)
и прогоняет через Ольгу → Егор → результаты.

Запуск: python3 run_demo.py [--olga http://localhost:8080] [--egor http://localhost:8001]
"""

import argparse
import json
import time
import urllib.request
import urllib.error
import sys

# ── Конфигурация ──────────────────────────────────────────────────────────────

SCENARIO = {
    "name": "vuln-http-server",
    "description": (
        "Анализ поверхности атаки уязвимого HTTP-сервера. "
        "Сервер содержит: Path Traversal, Command Injection, "
        "Buffer Overflow, Information Disclosure."
    ),
    "target_cmd": ["./vuln_server", "8080"],
    "taint_files": ["vuln_server.conf", "passwd", "shadow"],
    "taint_ports": [8080],
    "steps": [
        {"action": "wait", "params": {"seconds": 2},
         "description": "Ждём запуска сервера"},
        {"action": "http", "params": {"method": "GET", "url": "http://localhost:8080/"},
         "description": "Обычный запрос"},
        {"action": "http",
         "params": {"method": "GET",
                    "url": "http://localhost:8080/files?name=../../etc/passwd"},
         "description": "Path Traversal атака"},
        {"action": "http",
         "params": {"method": "GET",
                    "url": "http://localhost:8080/exec?cmd=id;cat /etc/shadow"},
         "description": "Command Injection атака"},
        {"action": "http",
         "params": {"method": "GET", "url": "http://localhost:8080/status"},
         "description": "Information Disclosure"},
    ],
}

# ── Реалистичные события ──────────────────────────────────────────────────────

def generate_events():
    """Генерирует события как от реального агента + TCG-плагина."""
    t = time.monotonic()
    events = []

    # === Фаза 1: Запуск сервера ===
    events.append({"kind": "process_start", "pid": 5000,
                   "cmd": "./vuln_server 8080", "ts": t})

    # Чтение конфига
    events.append({"kind": "syscall", "pid": 5000, "name": "openat",
                   "args": 'AT_FDCWD, "/etc/vuln_server.conf", O_RDONLY',
                   "ret": 3, "ts": t + 0.01})
    events.append({"kind": "syscall", "pid": 5000, "name": "read",
                   "args": "3, buf, 256", "ret": 128, "ts": t + 0.02})
    events.append({"kind": "syscall", "pid": 5000, "name": "close",
                   "args": "3", "ret": 0, "ts": t + 0.03})

    # Создание сокета и bind
    events.append({"kind": "syscall", "pid": 5000, "name": "socket",
                   "args": "AF_INET, SOCK_STREAM, 0", "ret": 4, "ts": t + 0.1})
    events.append({"kind": "syscall", "pid": 5000, "name": "bind",
                   "args": '4, {AF_INET, 0.0.0.0:8080}', "ret": 0, "ts": t + 0.11})
    events.append({"kind": "syscall", "pid": 5000, "name": "listen",
                   "args": "4, 10", "ret": 0, "ts": t + 0.12})

    # === Фаза 2: Обычный запрос GET / ===
    events.append({"kind": "syscall", "pid": 5000, "name": "accept",
                   "args": "4, {AF_INET, 10.0.2.2:40001}", "ret": 5, "ts": t + 1.0})
    events.append({"kind": "network", "src": "10.0.2.2", "sport": 40001,
                   "dst": "10.0.2.15", "dport": 8080, "proto": "TCP", "ts": t + 1.0})
    events.append({"kind": "syscall", "pid": 5000, "name": "fork",
                   "args": "", "ret": 5001, "ts": t + 1.01})

    events.append({"kind": "process_start", "pid": 5001,
                   "cmd": "./vuln_server (worker)", "ts": t + 1.02})
    events.append({"kind": "syscall", "pid": 5001, "name": "read",
                   "args": "5, buf, 1024", "ret": 78, "ts": t + 1.03})
    events.append({"kind": "syscall", "pid": 5001, "name": "write",
                   "args": "5, response, 45", "ret": 45, "ts": t + 1.04})
    events.append({"kind": "syscall", "pid": 5001, "name": "close",
                   "args": "5", "ret": 0, "ts": t + 1.05})
    events.append({"kind": "syscall", "pid": 5001, "name": "exit_group",
                   "args": "0", "ret": 0, "ts": t + 1.06})

    # === Фаза 3: Path Traversal — GET /files?name=../../etc/passwd ===
    events.append({"kind": "syscall", "pid": 5000, "name": "accept",
                   "args": "4, {AF_INET, 10.0.2.2:40002}", "ret": 6, "ts": t + 2.0})
    events.append({"kind": "network", "src": "10.0.2.2", "sport": 40002,
                   "dst": "10.0.2.15", "dport": 8080, "proto": "TCP", "ts": t + 2.0})
    events.append({"kind": "syscall", "pid": 5000, "name": "fork",
                   "args": "", "ret": 5002, "ts": t + 2.01})

    events.append({"kind": "process_start", "pid": 5002,
                   "cmd": "./vuln_server (worker)", "ts": t + 2.02})
    events.append({"kind": "syscall", "pid": 5002, "name": "read",
                   "args": "6, buf, 1024", "ret": 120, "ts": t + 2.03})
    # Path Traversal: открывает /var/www/files/../../etc/passwd = /etc/passwd
    events.append({"kind": "syscall", "pid": 5002, "name": "openat",
                   "args": 'AT_FDCWD, "/var/www/files/../../etc/passwd", O_RDONLY',
                   "ret": 7, "ts": t + 2.04})
    events.append({"kind": "syscall", "pid": 5002, "name": "read",
                   "args": "7, buf, 4096", "ret": 2048, "ts": t + 2.05})
    events.append({"kind": "syscall", "pid": 5002, "name": "write",
                   "args": "6, response, 2100", "ret": 2100, "ts": t + 2.06})
    events.append({"kind": "syscall", "pid": 5002, "name": "close",
                   "args": "7", "ret": 0, "ts": t + 2.07})
    events.append({"kind": "syscall", "pid": 5002, "name": "exit_group",
                   "args": "0", "ret": 0, "ts": t + 2.08})

    # === Фаза 4: Command Injection — GET /exec?cmd=id;cat /etc/shadow ===
    events.append({"kind": "syscall", "pid": 5000, "name": "accept",
                   "args": "4, {AF_INET, 10.0.2.2:40003}", "ret": 8, "ts": t + 3.0})
    events.append({"kind": "network", "src": "10.0.2.2", "sport": 40003,
                   "dst": "10.0.2.15", "dport": 8080, "proto": "TCP", "ts": t + 3.0})
    events.append({"kind": "syscall", "pid": 5000, "name": "fork",
                   "args": "", "ret": 5003, "ts": t + 3.01})

    events.append({"kind": "process_start", "pid": 5003,
                   "cmd": "./vuln_server (worker)", "ts": t + 3.02})
    events.append({"kind": "syscall", "pid": 5003, "name": "read",
                   "args": "8, buf, 1024", "ret": 95, "ts": t + 3.03})
    # Command Injection: popen("echo ... && id;cat /etc/shadow")
    events.append({"kind": "syscall", "pid": 5003, "name": "execve",
                   "args": '"/bin/sh", ["/bin/sh", "-c", "echo Running: id;cat /etc/shadow && id;cat /etc/shadow"]',
                   "ret": 0, "ts": t + 3.04})
    events.append({"kind": "syscall", "pid": 5003, "name": "fork",
                   "args": "", "ret": 5004, "ts": t + 3.05})

    events.append({"kind": "process_start", "pid": 5004,
                   "cmd": "cat /etc/shadow", "ts": t + 3.06})
    events.append({"kind": "syscall", "pid": 5004, "name": "openat",
                   "args": 'AT_FDCWD, "/etc/shadow", O_RDONLY',
                   "ret": 3, "ts": t + 3.07})
    events.append({"kind": "syscall", "pid": 5004, "name": "read",
                   "args": "3, buf, 4096", "ret": 1500, "ts": t + 3.08})
    events.append({"kind": "syscall", "pid": 5004, "name": "write",
                   "args": "1, shadow_content, 1500", "ret": 1500, "ts": t + 3.09})
    events.append({"kind": "syscall", "pid": 5004, "name": "exit_group",
                   "args": "0", "ret": 0, "ts": t + 3.10})

    events.append({"kind": "syscall", "pid": 5003, "name": "write",
                   "args": "8, response, 1600", "ret": 1600, "ts": t + 3.11})
    events.append({"kind": "syscall", "pid": 5003, "name": "exit_group",
                   "args": "0", "ret": 0, "ts": t + 3.12})

    # === Фаза 5: Info Disclosure — GET /status ===
    events.append({"kind": "syscall", "pid": 5000, "name": "accept",
                   "args": "4, {AF_INET, 10.0.2.2:40004}", "ret": 9, "ts": t + 4.0})
    events.append({"kind": "network", "src": "10.0.2.2", "sport": 40004,
                   "dst": "10.0.2.15", "dport": 8080, "proto": "TCP", "ts": t + 4.0})
    events.append({"kind": "syscall", "pid": 5000, "name": "fork",
                   "args": "", "ret": 5005, "ts": t + 4.01})

    events.append({"kind": "process_start", "pid": 5005,
                   "cmd": "./vuln_server (worker)", "ts": t + 4.02})
    events.append({"kind": "syscall", "pid": 5005, "name": "read",
                   "args": "9, buf, 1024", "ret": 65, "ts": t + 4.03})
    events.append({"kind": "syscall", "pid": 5005, "name": "write",
                   "args": "9, status_info, 180", "ret": 180, "ts": t + 4.04})
    events.append({"kind": "syscall", "pid": 5005, "name": "exit_group",
                   "args": "0", "ret": 0, "ts": t + 4.05})

    # === TCG-плагин: покрытие базовых блоков ===
    bb_addrs = [
        0x401000, 0x401020, 0x401080, 0x4010f0,  # main
        0x401200, 0x401240, 0x401280, 0x4012c0,  # load_config
        0x401400, 0x401440, 0x401480, 0x4014c0,  # handle_files (path traversal)
        0x401600, 0x401640, 0x401680, 0x4016c0,  # handle_exec (cmd injection)
        0x401800, 0x401840,                        # handle_status
        0x401900, 0x401940, 0x401980,              # parse_headers (overflow)
        0x401a00, 0x401a40, 0x401a80,              # handle_request
    ]
    for i, addr in enumerate(bb_addrs):
        events.append({"kind": "bb", "va": addr, "sz": 32 + (i % 48),
                        "ic": 1000 + i * 500, "ts": t + 0.5 + i * 0.1})

    # Обращения к памяти (стек, куча)
    mem_events = [
        {"va": 0x7ffd00001000, "sz": 8, "w": 0},   # read from stack
        {"va": 0x7ffd00001008, "sz": 64, "w": 1},   # write to stack (overflow!)
        {"va": 0x55a000002000, "sz": 512, "w": 1},  # write to heap (command buf)
        {"va": 0x55a000003000, "sz": 4096, "w": 0}, # read from heap (file content)
    ]
    for i, m in enumerate(mem_events):
        events.append({"kind": "mem", "va": m["va"], "sz": m["sz"],
                        "w": m["w"], "ic": 5000 + i * 200, "ts": t + 5.0 + i * 0.01})

    return events


# ── HTTP-утилиты ──────────────────────────────────────────────────────────────

def post_json(url, data):
    body = json.dumps(data).encode()
    req = urllib.request.Request(url, data=body,
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    resp = urllib.request.urlopen(req, timeout=30)
    return json.loads(resp.read())


def get_json(url):
    resp = urllib.request.urlopen(url, timeout=30)
    return json.loads(resp.read())


# ── Основной скрипт ──────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--olga", default="http://localhost:8080")
    parser.add_argument("--egor", default="http://localhost:8001")
    args = parser.parse_args()

    print("=" * 60)
    print("  РСТ — Демонстрация: уязвимый HTTP-сервер")
    print("=" * 60)

    # 1. Создаём сценарий
    print("\n[1] Создаём сценарий...")
    result = post_json(f"{args.olga}/scenarios/", SCENARIO)
    scenario_id = result["scenario_id"]
    print(f"    Сценарий: {scenario_id}")

    # 2. Запускаем сессию
    print("\n[2] Запускаем сессию...")
    result = post_json(
        f"{args.olga}/scenarios/{scenario_id}/run?image_path=/images/debian.qcow2&ram=4G",
        {}
    )
    session_id = result["session_id"]
    print(f"    Сессия: {session_id}")

    # 3. Генерируем и отправляем события
    events = generate_events()
    print(f"\n[3] Генерируем события: {len(events)} шт.")
    kinds = {}
    for e in events:
        k = e.get("kind", "?")
        kinds[k] = kinds.get(k, 0) + 1
    for k, v in sorted(kinds.items()):
        print(f"    {k}: {v}")

    # Отправляем в Ольгу (как от агента)
    agent_events = [e for e in events if e.get("kind") in
                    ("process_start", "syscall", "network")]
    tcg_events = [e for e in events if e.get("kind") in ("bb", "mem")]

    print(f"\n[4] Отправляем события в Ольгу...")
    r = post_json(f"{args.olga}/internal/agent_events",
                  {"session": session_id, "events": agent_events})
    print(f"    Агент: {r['count']} событий принято")

    r = post_json(f"{args.olga}/internal/tcg_events",
                  {"session": session_id, "events": tcg_events})
    print(f"    TCG:   {r['count']} событий принято")

    # 4. Запускаем анализ в Егоре
    print(f"\n[5] Запускаем анализ в Егоре...")
    r = post_json(f"{args.egor}/analyze", {
        "session_id": session_id,
        "events": events,
        "taint_files": SCENARIO["taint_files"],
        "taint_ports": SCENARIO["taint_ports"],
    })
    print(f"    Принято: {r['events_count']} событий")

    time.sleep(2)

    # 5. Получаем результаты
    print(f"\n[6] Результаты анализа:")
    print("-" * 60)

    # Поверхность атаки
    surface = get_json(f"{args.egor}/results/{session_id}/attack_surface")
    print(f"\n  ПОВЕРХНОСТЬ АТАКИ ({len(surface)} процессов):")
    for proc in surface:
        print(f"\n    PID {proc['pid']} — {proc['name']}")
        print(f"      Syscalls: {proc['syscall_count']}")
        print(f"      Файлы:   {proc['unique_files']}")
        if proc['connections']:
            print(f"      Сеть:    {len(proc['connections'])} соединений")
        if proc['top_syscalls']:
            top3 = proc['top_syscalls'][:3]
            print(f"      Топ:     {', '.join(s['name']+'('+str(s['count'])+')' for s in top3)}")

    # Граф вызовов
    cg = get_json(f"{args.egor}/results/{session_id}/call_graph")
    print(f"\n  ГРАФ ВЫЗОВОВ ({len(cg)} процессов):")
    for entry in cg:
        edges = entry["edges"][:5]
        chain = " → ".join(f"{e['from']}→{e['to']}" for e in edges)
        print(f"    PID {entry['pid']}: {chain}")

    # Сетевая сводка
    net = get_json(f"{args.egor}/results/{session_id}/network_summary")
    print(f"\n  СЕТЕВЫЕ СОЕДИНЕНИЯ ({len(net)}):")
    for c in net:
        print(f"    {c['src']}:{c['sport']} → {c['dst']}:{c['dport']} "
              f"({c['proto']}, {c['count']} пакетов)")

    # Дерево процессов
    tree = get_json(f"{args.egor}/results/{session_id}/process_graph")
    print(f"\n  ДЕРЕВО ПРОЦЕССОВ ({tree['total']} узлов):")
    def print_tree(nodes, indent=4):
        for n in nodes:
            print(f"{' '*indent}├── PID {n['pid']} ({n['name']})")
            if n.get("children"):
                print_tree(n["children"], indent + 4)
    print_tree(tree["roots"])

    print("\n" + "=" * 60)
    print("  Анализ завершён.")
    print(f"  Результаты доступны в UI: http://localhost:3000")
    print(f"  Session ID: {session_id}")
    print("=" * 60)


if __name__ == "__main__":
    main()
