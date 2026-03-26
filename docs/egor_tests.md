# Егор — Результаты тестирования

Модуль: Егор (аналитик, FastAPI)
Дата: 26.03.2026
Версия: 0.2.0
Python: 3.14.3, pytest 9.0.2, pytest-asyncio 1.3.0

## Сводка

| Показатель | Значение |
|---|---|
| Всего тестов | 15 |
| Пройдено | 15 |
| Провалено | 0 |
| Время выполнения | 1.04 сек |

## Результат запуска

```
tests/test_graphs.py::test_process_graph PASSED                   [  6%]
tests/test_graphs.py::test_call_graph PASSED                      [ 13%]
tests/test_graphs.py::test_call_graph_ignores_untainted PASSED    [ 20%]
tests/test_graphs.py::test_network_summary PASSED                 [ 26%]
tests/test_graphs.py::test_syscall_summary PASSED                 [ 33%]
tests/test_taint.py::test_taint_by_file PASSED                    [ 40%]
tests/test_taint.py::test_taint_propagation_to_child PASSED       [ 46%]
tests/test_taint.py::test_taint_by_port PASSED                    [ 53%]
tests/test_taint.py::test_no_taint_sources PASSED                 [ 60%]
tests/test_taint.py::test_attack_surface_has_syscall_count PASSED [ 66%]
tests/test_taint.py::test_top_syscalls PASSED                     [ 73%]
tests/test_worker_api.py::test_health PASSED                      [ 80%]
tests/test_worker_api.py::test_analyze_accepted PASSED            [ 86%]
tests/test_worker_api.py::test_results_not_ready PASSED           [ 93%]
tests/test_worker_api.py::test_full_analysis_cycle PASSED         [100%]

==================== 15 passed, 4 warnings in 1.04s ====================
```

## Описание тестов

### test_taint.py — Taint-движок (определение поверхности атаки)

| Тест | Описание |
|---|---|
| test_taint_by_file | Процесс, открывший файл из списка taint_files (secret.txt), помечается как tainted. Непомеченные процессы не попадают в поверхность атаки |
| test_taint_propagation_to_child | Дочерний процесс (fork) наследует пометку от родителя. PID 200 (child) помечен, потому что PID 100 (parent) был помечен |
| test_taint_by_port | Процесс помечается при сетевом трафике на порт из taint_ports. Трафик на порт 80 → процесс попадает в поверхность атаки |
| test_no_taint_sources | При пустых taint_files и taint_ports ни один процесс не помечается — поверхность атаки пуста |
| test_attack_surface_has_syscall_count | Помеченный процесс содержит счётчик syscalls и список уникальных файлов |
| test_top_syscalls | Топ системных вызовов корректно подсчитывается и сортируется по убыванию (50 read → read на первом месте) |

### test_graphs.py — Построение графов

| Тест | Описание |
|---|---|
| test_process_graph | Дерево процессов строится корректно: parent (PID 1) содержит child (PID 2) в children. Общее количество узлов = 2 |
| test_call_graph | Граф вызовов для помеченного процесса содержит рёбра openat→read и read→write, отражающие последовательность syscalls |
| test_call_graph_ignores_untainted | Непомеченные процессы не попадают в граф вызовов |
| test_network_summary | Сводка по сети: 2 уникальных соединения (TCP count=2, UDP count=1), дедупликация по src:sport→dst:dport |
| test_syscall_summary | Топ syscalls по процессам: PID 1 содержит openat, read, write, fork |

### test_worker_api.py — HTTP API Егора

| Тест | Описание |
|---|---|
| test_health | GET /health возвращает статус "ok" и имя сервиса "egor" |
| test_analyze_accepted | POST /analyze принимает события и возвращает accepted=True с количеством событий |
| test_results_not_ready | GET /results/{несуществующий_id}/attack_surface возвращает 404 |
| test_full_analysis_cycle | Полный цикл: отправка событий → синхронный анализ → проверка всех типов результатов (attack_surface, process_graph, call_graph, network_summary, syscall_summary). Процесс PID 10 помечен через taint_file "input.bin" |

## E2E тест (живой запуск)

Помимо unit-тестов был проведён сквозной тест с реально запущенными серверами Ольги (порт 8080) и Егора (порт 8001).

### Сценарий: анализ Redis-сервера

Входные данные: 16 событий, имитирующих работу redis-server.

```
Источники пометки:
  taint_files: ["dump.rdb", "redis.conf"]
  taint_ports: [6379]

События:
  - process_start: 2 (redis-server + fork-child)
  - syscall: 11 (openat, read, socket, bind, listen, accept, write, fork)
  - network: 3 (TCP-соединения на порт 6379)
```

### Результат: поверхность атаки

```json
[
  {
    "pid": 1000,
    "name": "redis-server",
    "parent_pid": null,
    "syscall_count": 10,
    "unique_files": ["/etc/redis/redis.conf", "/var/lib/redis/dump.rdb"],
    "connections": [
      {"src": "10.0.2.2", "sport": 54321, "dst": "10.0.2.15", "dport": 6379, "proto": "TCP"},
      {"src": "10.0.2.2", "sport": 54322, "dst": "10.0.2.15", "dport": 6379, "proto": "TCP"},
      {"src": "10.0.2.15", "sport": 6379, "dst": "10.0.2.2", "dport": 54321, "proto": "TCP"}
    ],
    "top_syscalls": [
      {"name": "openat", "count": 2},
      {"name": "read", "count": 2},
      {"name": "socket", "count": 1},
      {"name": "bind", "count": 1},
      {"name": "listen", "count": 1},
      {"name": "accept", "count": 1},
      {"name": "write", "count": 1},
      {"name": "fork", "count": 1}
    ]
  },
  {
    "pid": 1001,
    "name": "unknown",
    "parent_pid": 1000,
    "syscall_count": 1,
    "top_syscalls": [{"name": "write", "count": 1}]
  }
]
```

### Результат: граф вызовов

```
openat → read → socket → bind → listen → accept → read → openat → write → fork
```

### Результат: сетевая сводка

```
10.0.2.2:54321 → 10.0.2.15:6379  TCP  1 пакет
10.0.2.2:54322 → 10.0.2.15:6379  TCP  1 пакет
10.0.2.15:6379 → 10.0.2.2:54321  TCP  1 пакет
```

### Вывод

Taint-движок корректно определил:
- redis-server помечен через открытие redis.conf (taint_file) и трафик на порт 6379 (taint_port)
- Дочерний процесс (fork) унаследовал пометку от родителя
- Граф вызовов отражает реальную последовательность системных вызовов
- Сетевая сводка показывает все TCP-соединения к Redis

## Методика тестирования

- Unit-тесты: pytest + pytest-asyncio, in-process HTTP через ASGITransport
- Taint-движок тестируется напрямую без HTTP (чистая логика)
- Графы тестируются на синтетических наборах событий
- E2E: реальные серверы uvicorn, данные отправляются через Invoke-RestMethod (PowerShell)
- Внешние зависимости (QEMU, SSH) не требуются для тестирования аналитики
