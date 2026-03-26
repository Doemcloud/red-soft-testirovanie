# Ольга — Результаты тестирования

Модуль: Ольга (оркестратор, FastAPI)
Дата: 26.03.2026
Версия: 0.3.0
Python: 3.14.3, pytest 9.0.2, pytest-asyncio 1.3.0

## Сводка

| Показатель | Значение |
|---|---|
| Всего тестов | 21 |
| Пройдено | 21 |
| Провалено | 0 |
| Время выполнения | 0.77 сек |

## Результат запуска

```
tests/test_health.py::test_health PASSED                          [  4%]
tests/test_ingest.py::test_receive_tcg_events PASSED              [  9%]
tests/test_ingest.py::test_receive_agent_events PASSED            [ 14%]
tests/test_ingest.py::test_multiple_batches PASSED                [ 19%]
tests/test_scenarios.py::test_create_scenario PASSED              [ 23%]
tests/test_scenarios.py::test_get_scenario PASSED                 [ 28%]
tests/test_scenarios.py::test_list_scenarios PASSED               [ 33%]
tests/test_scenarios.py::test_update_scenario PASSED              [ 38%]
tests/test_scenarios.py::test_delete_scenario PASSED              [ 42%]
tests/test_scenarios.py::test_scenario_not_found PASSED           [ 47%]
tests/test_scenarios.py::test_run_scenario_creates_session PASSED [ 52%]
tests/test_scenarios.py::test_run_scenario_multiple_sessions PASSED [ 57%]
tests/test_scenarios.py::test_minimal_scenario PASSED             [ 61%]
tests/test_sessions.py::test_create_session PASSED                [ 66%]
tests/test_sessions.py::test_list_sessions_empty PASSED           [ 71%]
tests/test_sessions.py::test_list_sessions_after_create PASSED    [ 76%]
tests/test_sessions.py::test_get_session PASSED                   [ 80%]
tests/test_sessions.py::test_get_session_not_found PASSED         [ 85%]
tests/test_sessions.py::test_start_session PASSED                 [ 90%]
tests/test_sessions.py::test_start_session_not_found PASSED       [ 95%]
tests/test_sessions.py::test_session_stats_empty PASSED           [100%]

==================== 21 passed, 2 warnings in 0.77s ====================
```

## Описание тестов

### test_health.py — Проверка работоспособности сервиса

| Тест | Описание |
|---|---|
| test_health | GET /health возвращает статус "ok" и имя сервиса "olga" |

### test_ingest.py — Приём событий от TCG-плагина и агента

| Тест | Описание |
|---|---|
| test_receive_tcg_events | POST /internal/tcg_events принимает батч событий от TCG-плагина Алексея (BB coverage, mem access), сохраняет в collector, возвращает количество принятых |
| test_receive_agent_events | POST /internal/agent_events принимает события от агента внутри ВМ (syscalls, network), проверяет корректность сохранения по типам |
| test_multiple_batches | Несколько последовательных батчей корректно накапливаются в одной сессии |

### test_scenarios.py — CRUD сценариев и запуск сессий

| Тест | Описание |
|---|---|
| test_create_scenario | POST /scenarios/ создаёт сценарий с именем, командой, taint_files, taint_ports и шагами |
| test_get_scenario | GET /scenarios/{id} возвращает полные данные сценария, включая десериализованные steps, target_cmd, taint_files, taint_ports |
| test_list_scenarios | GET /scenarios/ возвращает список всех сценариев |
| test_update_scenario | PUT /scenarios/{id} обновляет отдельные поля (name, taint_ports), остальные остаются без изменений |
| test_delete_scenario | DELETE /scenarios/{id} удаляет сценарий, повторный GET возвращает 404 |
| test_scenario_not_found | GET /scenarios/{несуществующий_id} возвращает 404 |
| test_run_scenario_creates_session | POST /scenarios/{id}/run создаёт сессию с параметрами из сценария (image_path, ram, taint_input) |
| test_run_scenario_multiple_sessions | Один сценарий может порождать несколько сессий на разных образах |
| test_minimal_scenario | Сценарий без шагов и без taint-источников создаётся корректно |

### test_sessions.py — Управление сессиями анализа

| Тест | Описание |
|---|---|
| test_create_session | POST /sessions/ создаёт сессию с указанными параметрами |
| test_list_sessions_empty | GET /sessions/ на пустой БД возвращает пустой список |
| test_list_sessions_after_create | После создания сессии она появляется в списке |
| test_get_session | GET /sessions/{id} возвращает полные данные сессии (name, ram, status, image_path) |
| test_get_session_not_found | GET /sessions/{несуществующий_id} возвращает 404 |
| test_start_session | POST /sessions/{id}/start переводит статус в "starting", фоновая задача замокана |
| test_start_session_not_found | POST /sessions/{несуществующий_id}/start возвращает 404 |
| test_session_stats_empty | GET /sessions/{id}/stats для сессии без событий возвращает total=0 |

## Методика тестирования

- Каждый тест использует изолированную SQLite БД (файл в tmp_path)
- Внешние зависимости (QEMU, Егор) замоканы через unittest.mock
- HTTP-клиент: httpx.AsyncClient с ASGITransport (in-process, без реального сервера)
- Фреймворк: pytest + pytest-asyncio в режиме auto
