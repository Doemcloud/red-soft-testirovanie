# 3. Установка

## Вариант 1: Docker Compose (рекомендуется)

Самый простой способ — все модули поднимаются одной командой.

### Шаги

```bash
# 1. Клонировать репозиторий
git clone <repo_url>
cd rst

# 2. Создать директорию для образов
mkdir -p images
cp /path/to/your/image.qcow2 images/

# 3. Запустить
docker compose up --build -d
```

### Порты

| Сервис | Порт | Назначение |
|---|---|---|
| Мария (UI) | 3000 | Веб-интерфейс |
| Ольга (API) | 8080 | REST API |
| Егор (анализ) | 8001 | Внутренний API аналитики |

После запуска откройте http://localhost:3000 в браузере.

## Вариант 2: Ручная установка

### 3.1. Сборка Алексея (C++)

```bash
cd rst/aleksey
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
sudo cp build/aleksey /usr/local/bin/
```

Для сборки TCG-плагина нужны заголовки QEMU:

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release \
    -DQEMU_INCLUDE_DIR=/path/to/qemu/include
cmake --build build
# rst_plugin.so появится в build/
```

### 3.2. Установка Ольги

```bash
cd rst/olga
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 3.3. Установка Егора

```bash
cd rst/egor
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 3.4. Установка Марии

```bash
cd rst/maria
npm install
npm run build
# Статика в dist/, раздавать через nginx или любой HTTP-сервер
```

### 3.5. Запуск

Три терминала:

```bash
# Терминал 1 — Ольга
cd rst/olga
DB_PATH=./rst.db EGOR_URL=http://localhost:8001 \
    python3 -m uvicorn main:app --host 0.0.0.0 --port 8080

# Терминал 2 — Егор
cd rst/egor
REPORTS_DIR=./reports \
    python3 -m uvicorn worker:app --host 0.0.0.0 --port 8001

# Терминал 3 — Мария (dev-режим)
cd rst/maria
npm run dev
```

## Проверка установки

```bash
# Ольга
curl http://localhost:8080/health
# {"status":"ok","service":"olga","version":"0.3.0"}

# Егор
curl http://localhost:8001/health
# {"status":"ok","service":"egor"}

# Мария
# Откройте http://localhost:3000 в браузере
```
