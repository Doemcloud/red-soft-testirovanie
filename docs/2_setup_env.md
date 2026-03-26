# 2. Требования и подготовка окружения

## Системные требования

| Компонент | Минимум | Рекомендуется |
|---|---|---|
| ОС хоста | Linux x86_64 (Debian 12, Ubuntu 22+, РЕД ОС 8, Alt 10+) | Debian 12 / Ubuntu 24 |
| RAM | 8 ГБ | 16 ГБ и более |
| Диск | 20 ГБ свободного места | 100 ГБ (зависит от размера образов ВМ) |
| CPU | 4 ядра | 8 ядер |
| Python | 3.11+ | 3.12+ |
| Docker | 24.0+ (опционально) | 25.0+ |
| QEMU | 7.2+ | 8.0+ |
| GCC/G++ | 10+ (для сборки Алексея) | 12+ |
| CMake | 3.16+ | 3.25+ |
| Node.js | 18+ (для сборки Марии) | 20+ |

## Подготовка хоста

### Установка зависимостей (Debian/Ubuntu)

```bash
sudo apt update
sudo apt install -y \
    python3 python3-pip python3-venv \
    qemu-system-x86 qemu-utils \
    cmake g++ gcc make \
    openssh-client sshpass \
    tcpdump strace \
    nodejs npm
```

### Установка зависимостей (РЕД ОС 8)

```bash
sudo dnf install -y \
    python3 python3-pip \
    qemu-system-x86 qemu-img \
    cmake gcc-c++ gcc make \
    openssh-clients sshpass \
    tcpdump strace \
    nodejs npm
```

### Проверка QEMU

```bash
qemu-system-x86_64 --version
# QEMU emulator version 7.2.0 или выше
```

### Проверка Python

```bash
python3 --version
# Python 3.11 или выше
```

## Подготовка образа виртуальной машины

РСТ работает с образами дисков в формате qcow2. Внутри образа должна быть установлена 64-битная Linux-система.

### Требования к гостевой ОС

- 64-битная Linux (Debian, Ubuntu, РЕД ОС, Alt и др.)
- Установлен SSH-сервер (openssh-server)
- Установлены strace и tcpdump
- Установлен Python 3 (для агента)
- Настроен root-доступ по SSH (или другой пользователь с sudo)

### Создание образа с нуля

```bash
# Создать пустой образ 20 ГБ
qemu-img create -f qcow2 myimage.qcow2 20G

# Установить ОС с ISO
qemu-system-x86_64 -m 4G -hda myimage.qcow2 -cdrom debian-12.iso -boot d
```

### Подготовка существующего образа

Запустите образ и установите необходимые пакеты:

```bash
# Запустить ВМ
qemu-system-x86_64 -m 4G -hda myimage.qcow2 \
    -netdev user,id=net0,hostfwd=tcp::2222-:22 \
    -device virtio-net,netdev=net0

# В другом терминале — подключиться по SSH
ssh -p 2222 root@localhost

# Внутри ВМ
apt install -y openssh-server strace tcpdump python3
systemctl enable ssh
```

### Размещение исследуемого ПО

Скопируйте исследуемое приложение в образ:

```bash
scp -P 2222 ./my_application root@localhost:/home/user/
```

Рекомендуется собирать исследуемое ПО с отладочной информацией (флаг -g для GCC) для более точного анализа.
