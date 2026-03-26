# 4. Быстрый старт

Пошаговый пример: анализ поверхности атаки Redis-сервера.

## Шаг 1. Создать сценарий

Сценарий описывает что запускать и что помечать.

```bash
curl -X POST http://localhost:8080/scenarios/ \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "redis-attack",
    "description": "Анализ поверхности атаки Redis при записи/чтении данных",
    "target_cmd": ["/usr/bin/redis-server", "--port", "6379"],
    "taint_files": ["dump.rdb", "redis.conf"],
    "taint_ports": [6379],
    "steps": [
      {"action": "wait", "params": {"seconds": 5}, "description": "Ждём запуска Redis"},
      {"action": "shell", "params": {"cmd": "redis-cli SET key secret_value"}, "description": "Записать данные"},
      {"action": "shell", "params": {"cmd": "redis-cli GET key"}, "description": "Прочитать данные"}
    ]
  }'
```

Ответ:
```json
{"scenario_id": "79b58dff-5b6a-4686-b58c-387fc91b12ad"}
```

## Шаг 2. Запустить сессию из сценария

Указываем образ ВМ и объём RAM:

```bash
curl -X POST "http://localhost:8080/scenarios/79b58dff-.../run?image_path=/images/debian.qcow2&ram=4G"
```

Ответ:
```json
{"session_id": "1ffcc5f8-...", "scenario_id": "79b58dff-..."}
```

## Шаг 3. Запустить ВМ

```bash
curl -X POST http://localhost:8080/sessions/1ffcc5f8-.../start
```

Что происходит:
1. Ольга через Алексея запускает QEMU с TCG-плагином
2. Ожидает загрузки гостевой ОС (~15 сек)
3. Копирует агент в ВМ по SSH
4. Запускает агент: strace + tcpdump на целевом процессе
5. Данные начинают поступать в Ольгу

## Шаг 4. Наблюдать за сбором данных

```bash
curl http://localhost:8080/sessions/1ffcc5f8-.../stats
```

Ответ:
```json
{"total": 15420, "by_kind": {"syscall": 12000, "network": 3000, "process_start": 2, "bb": 418}}
```

## Шаг 5. Остановить и запустить анализ

```bash
curl -X POST http://localhost:8080/sessions/1ffcc5f8-.../stop
```

Ольга останавливает QEMU, собирает все события и отправляет Егору. Егор выполняет taint-анализ и строит графы.

## Шаг 6. Получить результаты

```bash
# Поверхность атаки
curl http://localhost:8080/sessions/1ffcc5f8-.../results/attack_surface

# Граф вызовов
curl http://localhost:8080/sessions/1ffcc5f8-.../results/call_graph

# Граф процессов
curl http://localhost:8080/sessions/1ffcc5f8-.../results/process_graph

# Сетевая сводка
curl http://localhost:8080/sessions/1ffcc5f8-.../results/network_summary

# PDF-отчёт
curl http://localhost:8001/results/1ffcc5f8-.../report/pdf -o report.pdf
```

## Шаг 7. Интерпретация результатов

Пример поверхности атаки:

```json
{
  "pid": 1000,
  "name": "redis-server",
  "syscall_count": 10,
  "unique_files": ["/etc/redis/redis.conf", "/var/lib/redis/dump.rdb"],
  "connections": [
    {"src": "10.0.2.2", "sport": 54321, "dst": "10.0.2.15", "dport": 6379, "proto": "TCP"}
  ],
  "top_syscalls": [
    {"name": "read", "count": 2},
    {"name": "openat", "count": 2},
    {"name": "write", "count": 1}
  ]
}
```

Это означает:
- redis-server обрабатывает помеченные данные (файл redis.conf и трафик на порт 6379)
- Основные операции: чтение файлов, сетевой ввод-вывод
- Дочерние процессы (fork) наследуют пометку
