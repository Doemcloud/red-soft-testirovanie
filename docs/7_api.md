# 7. API-справочник

Базовый URL: `http://localhost:8080`

## Сценарии

| Метод | Путь | Описание |
|---|---|---|
| POST | /scenarios/ | Создать сценарий |
| GET | /scenarios/ | Список сценариев |
| GET | /scenarios/{id} | Получить сценарий |
| PUT | /scenarios/{id} | Обновить сценарий |
| DELETE | /scenarios/{id} | Удалить сценарий |
| POST | /scenarios/{id}/run?image_path=...&ram=... | Создать сессию из сценария |

## Сессии

| Метод | Путь | Описание |
|---|---|---|
| POST | /sessions/ | Создать сессию напрямую |
| GET | /sessions/ | Список сессий |
| GET | /sessions/{id} | Получить сессию |
| POST | /sessions/{id}/start | Запустить ВМ и агент |
| POST | /sessions/{id}/stop | Остановить ВМ, запустить анализ |
| POST | /sessions/{id}/snapshot?name=... | Сохранить снапшот ВМ |
| GET | /sessions/{id}/stats | Статистика собранных событий |

## Результаты

| Метод | Путь | Описание |
|---|---|---|
| GET | /sessions/{id}/results/ | Список доступных типов |
| GET | /sessions/{id}/results/attack_surface | Поверхность атаки |
| GET | /sessions/{id}/results/call_graph | Граф вызовов |
| GET | /sessions/{id}/results/process_graph | Граф процессов |
| GET | /sessions/{id}/results/syscall_summary | Сводка syscalls |
| GET | /sessions/{id}/results/network_summary | Сводка сети |
| GET | /sessions/{id}/results/taint_trace | Трасса помеченных данных |

## Внутренние эндпоинты (приём данных)

| Метод | Путь | Описание |
|---|---|---|
| POST | /internal/tcg_events | Приём событий от TCG-плагина |
| POST | /internal/agent_events | Приём событий от агента |

Формат тела запроса:
```json
{
  "session": "<session_id>",
  "events": [
    {"kind": "syscall", "pid": 1000, "name": "openat", "args": "...", "ret": 3},
    {"kind": "network", "src": "10.0.2.15", "sport": 12345, "dst": "1.2.3.4", "dport": 80, "proto": "TCP"}
  ]
}
```

## Егор (порт 8001)

| Метод | Путь | Описание |
|---|---|---|
| POST | /analyze | Запустить анализ событий |
| GET | /results/{session_id} | Все результаты |
| GET | /results/{session_id}/{type} | Конкретный тип результата |
| GET | /results/{session_id}/report/pdf | Скачать PDF-отчёт |
| GET | /health | Проверка работоспособности |

## Служебные

| Метод | Путь | Описание |
|---|---|---|
| GET | /health | Проверка работоспособности Ольги |
