# Демон резервного копирования для Linux

## Описание
Демон для автоматического создания резервных копий указанных каталогов с заданной периодичностью. Программа работает в фоновом режиме и интегрируется с systemd для автозапуска.

## Настройка конфигурации:
SOURCE_DIR=/home/user/documents
BACKUP_DIR=/home/user/backups
INTERVAL=60

## Настройка systemd сервиса:
[Unit]
Description=Backup Daemon
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/backup
Restart=always

[Install]
WantedBy=multi-user.target

## Управление демоном:
# Запуск демона
sudo backupctl start
# или
sudo systemctl start backup-daemon

# Остановка демона
sudo backupctl stop

# Перезапуск
sudo backupctl restart

# Проверка статуса
sudo backupctl status

# Мониторинг в реальном времени
sudo backupctl monitor

# Просмотр логов
sudo backupctl logs

## Просмотр логов journalctl:
# Все логи демона
sudo journalctl -t backup-daemon

# Логи в реальном времени
sudo journalctl -t backup-daemon -f

## Структура файлов:
/usr/local/bin/backup      # Исполняемый файл демона
/usr/local/bin/backupctl          # Скрипт управления
/etc/backup.conf                  # Файл конфигурации
/etc/systemd/system/backup.service # Systemd сервис
/var/run/backup.pid               # PID-файл демона
/tmp/backup-status.txt            # Файл статуса

## Требования:
Компилятор C++ с поддержкой C++17

Linux с systemd

Утилита tar для создания архивов
