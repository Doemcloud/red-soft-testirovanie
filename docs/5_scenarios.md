# 5. Работа со сценариями

## Что такое сценарий

Сценарий — это шаблон анализа. Он описывает:
- Какое приложение запускать (`target_cmd`)
- Какие данные помечать (`taint_files`, `taint_ports`)
- Какие действия выполнить внутри ВМ (`steps`)

Из одного сценария можно создать множество сессий на разных образах ВМ.

## Создание сценария

```bash
curl -X POST http://localhost:8080/scenarios/ \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "nginx-test",
    "description": "Анализ nginx при обработке HTTP-запросов",
    "target_cmd": ["nginx", "-g", "daemon off;"],
    "taint_files": ["nginx.conf", "access.log"],
    "taint_ports": [80, 443],
    "steps": [
      {"action": "wait", "params": {"seconds": 3}, "description": "Ждём запуска nginx"},
      {"action": "shell", "params": {"cmd": "curl http://localhost/"}, "description": "GET /"},
      {"action": "shell", "params": {"cmd": "curl -X POST -d secret http://localhost/api"}, "description": "POST с данными"}
    ]
  }'
```

## Параметры сценария

| Поле | Тип | Обязательное | Описание |
|---|---|---|---|
| name | string | да | Название сценария |
| description | string | нет | Описание |
| target_cmd | string[] | да | Команда запуска исследуемого ПО |
| taint_files | string[] | нет | Файлы-источники пометки (имена файлов в гостевой ОС) |
| taint_ports | int[] | нет | Порты-источники пометки (TCP) |
| steps | Step[] | нет | Шаги сценария |

## Типы шагов

### shell — выполнить команду

```json
{"action": "shell", "params": {"cmd": "redis-cli SET key value"}, "description": "Записать данные"}
```

### wait — пауза

```json
{"action": "wait", "params": {"seconds": 5}, "description": "Ждём запуска сервиса"}
```

### http — HTTP-запрос к сервису в ВМ

```json
{"action": "http", "params": {"method": "POST", "url": "http://localhost:8080/api", "body": "{\"key\":\"value\"}"}}
```

### file_write — записать файл в ВМ

```json
{"action": "file_write", "params": {"path": "/tmp/input.txt", "content": "secret data"}}
```

## Источники пометки (taint sources)

Taint-анализ начинается с определения источников данных, которые контролирует злоумышленник.

### taint_files

Имена файлов в гостевой ОС. Когда процесс открывает файл, имя которого содержит одну из указанных строк, процесс помечается.

```json
"taint_files": ["secret.txt", "config.cfg", "input.bin"]
```

Сопоставление нестрогое: если указано `"secret.txt"`, то пометится процесс, открывший `/home/user/data/secret.txt` или `/tmp/secret.txt`.

### taint_ports

TCP-порты. Когда фиксируется сетевой трафик на указанный порт (src или dst), все активные процессы помечаются.

```json
"taint_ports": [80, 443, 6379]
```

## Запуск сессии из сценария

```bash
# Запустить на конкретном образе
curl -X POST "http://localhost:8080/scenarios/<id>/run?image_path=/images/debian.qcow2&ram=4G"
```

Параметры:
- `image_path` (обязательный) — путь к образу .qcow2
- `ram` (опциональный, по умолчанию 2G) — объём RAM для ВМ

Результат — создаётся сессия с параметрами из сценария.

## Переиспользование сценария

Один сценарий можно запускать многократно:

```bash
# На разных образах
curl -X POST "http://localhost:8080/scenarios/<id>/run?image_path=/images/debian.qcow2"
curl -X POST "http://localhost:8080/scenarios/<id>/run?image_path=/images/redos8.qcow2"
curl -X POST "http://localhost:8080/scenarios/<id>/run?image_path=/images/ubuntu24.qcow2"
```

Каждый запуск создаёт отдельную сессию с уникальным session_id.

## Редактирование сценария

```bash
curl -X PUT http://localhost:8080/scenarios/<id> \
  -H 'Content-Type: application/json' \
  -d '{
    "taint_ports": [6379, 6380],
    "steps": [
      {"action": "wait", "params": {"seconds": 3}},
      {"action": "shell", "params": {"cmd": "redis-cli SET key value"}},
      {"action": "shell", "params": {"cmd": "redis-cli CONFIG SET requirepass secret"}}
    ]
  }'
```

Обновляются только указанные поля, остальные сохраняются.

## Удаление сценария

```bash
curl -X DELETE http://localhost:8080/scenarios/<id>
```

## Примеры сценариев

### Веб-сервер (nginx)

```json
{
  "name": "nginx-http",
  "target_cmd": ["nginx", "-g", "daemon off;"],
  "taint_files": ["nginx.conf"],
  "taint_ports": [80, 443],
  "steps": [
    {"action": "wait", "params": {"seconds": 3}},
    {"action": "shell", "params": {"cmd": "curl http://localhost/"}},
    {"action": "shell", "params": {"cmd": "curl -X POST -d 'user=admin&pass=123' http://localhost/login"}}
  ]
}
```

### База данных (PostgreSQL)

```json
{
  "name": "postgres-test",
  "target_cmd": ["su", "-", "postgres", "-c", "postgres -D /var/lib/postgresql/data"],
  "taint_files": ["pg_hba.conf", "postgresql.conf"],
  "taint_ports": [5432],
  "steps": [
    {"action": "wait", "params": {"seconds": 10}},
    {"action": "shell", "params": {"cmd": "psql -U postgres -c 'CREATE TABLE test (data TEXT);'"}},
    {"action": "shell", "params": {"cmd": "psql -U postgres -c \"INSERT INTO test VALUES ('secret');\""}}
  ]
}
```

### Пользовательское приложение

```json
{
  "name": "my-app",
  "target_cmd": ["/home/user/my_app", "--config", "/etc/my_app.cfg"],
  "taint_files": ["my_app.cfg", "input.dat"],
  "taint_ports": [8080],
  "steps": [
    {"action": "wait", "params": {"seconds": 2}},
    {"action": "file_write", "params": {"path": "/tmp/input.dat", "content": "malicious payload"}},
    {"action": "shell", "params": {"cmd": "/home/user/my_app --process /tmp/input.dat"}}
  ]
}
```