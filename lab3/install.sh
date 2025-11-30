#!/bin/bash

echo "Установка системного аудитора для Linux"

# Создаем виртуальное окружение
echo "Создание виртуального окружения..."
python3 -m venv audit_env

# Активируем виртуальное окружение
echo "Активация виртуального окружения..."
source audit_env/bin/activate

# Устанавливаем системные зависимости
echo "Установка системных пакетов..."
sudo apt update
sudo apt install -y python3-tk python3-venv build-essential

# Устанавливаем Python пакеты в виртуальное окружение
echo "Установка Python пакетов..."
audit_env/bin/pip install --upgrade pip
audit_env/bin/pip install psutil watchdog matplotlib pytz

# Создаем директорию для логов
sudo mkdir -p /var/log/system_audit
sudo chmod 755 /var/log/system_audit

echo "Установка завершена!"
echo "Для запуска программы выполните: sudo ./run_auditor.sh"
