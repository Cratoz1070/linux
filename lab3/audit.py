#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import tkinter as tk  # для графического интерфейса
from tkinter import ttk, messagebox, scrolledtext, filedialog  # разные виджеты для интерфейса
import sqlite3  # для работы с базой данных
import os  # для работы с файловой системой
import time  # для работы со временем и паузами
import smtplib  # для отправки email
from email.mime.text import MIMEText  # для создания текстовых email
from email.mime.multipart import MIMEMultipart  # для email с вложениями
from email.mime.base import MIMEBase  # базовый класс для вложений
from email import encoders  # для кодирования вложений
import threading  # для многопоточности
from datetime import datetime, timedelta  # для работы с датами и временем
import matplotlib.pyplot as plt  # для построения графиков
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg  # для встраивания графиков в tkinter
import hashlib  # для хеширования (пока не используется, но может пригодиться)
import subprocess  # для запуска внешних команд
import psutil  # для получения информации о системе и процессах
from watchdog.observers import Observer  # для отслеживания изменений файлов
from watchdog.events import FileSystemEventHandler  # обработчик событий файловой системы
import json  # для работы с json форматом
import configparser  # для чтения конфигурационных файлов
import queue  # для очереди событий
import logging  # для логирования
import pytz  # для работы с часовыми поясами
import tempfile  # для создания временных файлов
import ssl  # для безопасного соединения с email

# настройка логирования чтобы видеть ошибки
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# московское время чтобы было по нашему
MOSCOW_TZ = pytz.timezone('Europe/Moscow')

def get_moscow_time():
    """возвращает текущее время в московском часовом поясе"""
    return datetime.now(MOSCOW_TZ)

class ThreadSafeDatabase:
    def __init__(self, db_path):
        self.db_path = db_path
        self.lock = threading.Lock()  # блокировка чтобы не было гонки данных
        self.setup_database()

    def setup_database(self):
        with self.lock:
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)  # создаем папку если нет
            conn = sqlite3.connect(self.db_path, timeout=30.0)
            cursor = conn.cursor()
            # создаем таблицу событий если ее нет
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    event_type TEXT,
                    user TEXT,
                    process_name TEXT,
                    file_path TEXT,
                    network_operation TEXT,
                    details TEXT,
                    severity TEXT DEFAULT 'INFO'
                )
            ''')

            # таблица для оповещений
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    alert_type TEXT,
                    message TEXT,
                    resolved INTEGER DEFAULT 0
                )
            ''')
            conn.commit()
            conn.close()

    def execute_query(self, query, params=(), fetch=False):
        with self.lock:
            try:
                conn = sqlite3.connect(self.db_path, timeout=30.0)
                cursor = conn.cursor()
                cursor.execute(query, params)
                if fetch:
                    result = cursor.fetchall()
                else:
                    result = None
                conn.commit()
                conn.close()
                return result
            except sqlite3.Error as e:
                logging.error(f"Ошибка базы данных: {e}")
                if fetch:
                    return []
                return None

    def insert_event(self, event_type, user="", process_name="", file_path="", network_operation="", details="", severity="INFO"):
        query = '''
            INSERT INTO events (event_type, user, process_name, file_path, network_operation, details, severity)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        '''
        return self.execute_query(query, (event_type, user, process_name, file_path, network_operation, details, severity))

class EventQueue:
    def __init__(self, database):
        self.database = database
        self.queue = queue.Queue()  # очередь для событий
        self.running = True
        self.worker_thread = threading.Thread(target=self._process_events, daemon=True)
        self.worker_thread.start()
        
    def _process_events(self):
        while self.running:
            try:
                event_data = self.queue.get(timeout=1.0)
                if event_data is None:
                    break
                    
                event_type, user, process_name, file_path, network_operation, details, severity = event_data
                self.database.insert_event(event_type, user, process_name, file_path, network_operation, details, severity)
                self.queue.task_done()
                
            except queue.Empty:
                continue
            except Exception as e:
                logging.error(f"Ошибка обработки события: {e}")
                time.sleep(0.1)
                
    def add_event(self, event_type, user="", process_name="", file_path="", network_operation="", details="", severity="INFO"):
        try:
            self.queue.put((event_type, user, process_name, file_path, network_operation, details, severity))
        except Exception as e:
            logging.error(f"Ошибка добавления события в очередь: {e}")
            
    def stop(self):
        self.running = False
        self.queue.put(None)

class ConfigManager:
    def __init__(self):
        self.config_file = "audit_config.ini"
        self.default_config = {
            'Database': {
                'path': '/var/log/system_audit/audit.db',
                'max_size_mb': '100'
            },
            'Email': {
                'smtp_server': 'smtp.gmail.com',
                'smtp_port': '587',
                'email_from': '',
                'email_to': '',
                'email_password': ''
            },
            'Monitoring': {
                'monitor_files': 'True',
                'monitor_processes': 'True',
                'monitor_network': 'True',
                'watched_dirs': '["/", "/home", "/etc", "/var", "/opt"]'
            }
        }
        self.load_config()

    def load_config(self):
        self.config = configparser.ConfigParser()
        if not os.path.exists(self.config_file):
            self.create_default_config()
        self.config.read(self.config_file)

    def create_default_config(self):
        for section, options in self.default_config.items():
            self.config[section] = options
        with open(self.config_file, 'w') as f:
            self.config.write(f)

    def get(self, section, option):
        try:
            return self.config.get(section, option)
        except:
            return self.default_config[section][option]

class SystemAuditor:
    def __init__(self, config):
        self.config = config
        self.db_path = config.get('Database', 'path')
        self.max_size_mb = int(config.get('Database', 'max_size_mb'))
        
        self.database = ThreadSafeDatabase(self.db_path)
        self.event_queue = EventQueue(self.database)
        
    def log_event(self, event_type, user="", process_name="", file_path="", network_operation="", details="", severity="INFO"):
        self.check_log_rotation()
        self.event_queue.add_event(event_type, user, process_name, file_path, network_operation, details, severity)

    def check_log_rotation(self):
        if os.path.exists(self.db_path):
            size_mb = os.path.getsize(self.db_path) / (1024 * 1024)
            if size_mb > self.max_size_mb:  # если файл слишком большой
                backup_path = f"{self.db_path}.backup.{int(time.time())}"
                os.rename(self.db_path, backup_path)
                self.database.setup_database()
                self.log_event("СИСТЕМА", "root", "audit_tool", "", "", f"Ротация логов: {backup_path}", "ИНФО")

class FileMonitor(FileSystemEventHandler):
    def __init__(self, auditor):
        self.auditor = auditor
        self.sensitive_files = ['/etc/passwd', '/etc/shadow', '/etc/sudoers', '/etc/gshadow']  # важные файлы
        # исключаем системные директории и саму базу данных аудита
        self.ignored_dirs = ['/proc', '/sys', '/dev', '/run', '/var/log/system_audit']
        self.ignored_patterns = ['*.swp', '*.swx', '*.tmp', '*.temp', 'audit.db*']

    def should_ignore(self, path):
        """проверяет, нужно ли игнорировать путь"""
        # игнорируем системные директории
        for ignored_dir in self.ignored_dirs:
            if path.startswith(ignored_dir):
                return True
        
        # игнорируем временные файлы и своп-файлы
        for pattern in self.ignored_patterns:
            if path.endswith(pattern.replace('*', '')) or pattern in path:
                return True
        
        # игнорируем саму базу данных аудита
        if 'audit.db' in path:
            return True
            
        return False

    def on_modified(self, event):
        if not event.is_directory and not self.should_ignore(event.src_path):
            severity = "ПРЕДУПРЕЖДЕНИЕ" if event.src_path in self.sensitive_files else "ИНФО"
            self.auditor.log_event(
                event_type="ФАЙЛ_ИЗМЕНЕН",
                user=os.getenv("USER", "неизвестно"),
                file_path=event.src_path,
                details=f"Файл изменен: {event.src_path}",
                severity=severity
            )

    def on_created(self, event):
        if not event.is_directory and not self.should_ignore(event.src_path):
            self.auditor.log_event(
                event_type="ФАЙЛ_СОЗДАН",
                user=os.getenv("USER", "неизвестно"),
                file_path=event.src_path,
                details=f"Файл создан: {event.src_path}",
                severity="ИНФО"
            )

    def on_deleted(self, event):
        if not event.is_directory and not self.should_ignore(event.src_path):
            severity = "ПРЕДУПРЕЖДЕНИЕ" if event.src_path in self.sensitive_files else "ИНФО"
            self.auditor.log_event(
                event_type="ФАЙЛ_УДАЛЕН",
                user=os.getenv("USER", "неизвестно"),
                file_path=event.src_path,
                details=f"Файл удален: {event.src_path}",
                severity=severity
            )

    def on_moved(self, event):
        if not event.is_directory and not self.should_ignore(event.src_path):
            self.auditor.log_event(
                event_type="ФАЙЛ_ПЕРЕМЕЩЕН",
                user=os.getenv("USER", "неизвестно"),
                file_path=f"{event.src_path} -> {event.dest_path}",
                details=f"Файл перемещен: {event.src_path} -> {event.dest_path}",
                severity="ИНФО"
            )

class AuditGUI:
    def __init__(self, root):
        self.root = root
        self.config = ConfigManager()
        self.auditor = SystemAuditor(self.config)
        self.current_report_data = None
        self.setup_gui()
        self.start_monitoring()
        
    def setup_gui(self):
        self.root.title("Системный аудит - Мониторинг Linux")
        self.root.geometry("1400x900")

        # создание вкладок
        notebook = ttk.Notebook(self.root)
        
        # вкладка событий
        events_frame = ttk.Frame(notebook)
        notebook.add(events_frame, text="Монитор событий")
        self.setup_events_tab(events_frame)
        
        # вкладка журнала аудита
        audit_log_frame = ttk.Frame(notebook)
        notebook.add(audit_log_frame, text="Журнал аудита")
        self.setup_audit_log_tab(audit_log_frame)
        
        # вкладка оповещений
        alerts_frame = ttk.Frame(notebook)
        notebook.add(alerts_frame, text="Настройка отчетов")
        self.setup_alerts_tab(alerts_frame)
        
        # вкладка отчетов
        reports_frame = ttk.Frame(notebook)
        notebook.add(reports_frame, text="Отчеты и аналитика")
        self.setup_reports_tab(reports_frame)
        
        # вкладка настроек
        settings_frame = ttk.Frame(notebook)
        notebook.add(settings_frame, text="Настройки")
        self.setup_settings_tab(settings_frame)
        
        notebook.pack(fill="both", expand=True, padx=10, pady=10)

        # статус бар внизу окна
        self.status_var = tk.StringVar()
        self.status_var.set("Готов")
        status_bar = ttk.Label(self.root, textvariable=self.status_var, relief="sunken")
        status_bar.pack(side="bottom", fill="x")

    def setup_events_tab(self, parent):
        # панель фильтров
        filter_frame = ttk.LabelFrame(parent, text="Фильтры событий")
        filter_frame.pack(fill="x", padx=5, pady=5)
        
        # первая строка фильтров
        row1 = ttk.Frame(filter_frame)
        row1.pack(fill="x", padx=5, pady=2)
        
        ttk.Label(row1, text="Тип события:").pack(side="left", padx=5)
        self.event_type_var = tk.StringVar()
        event_types = ["ВСЕ", "ПРОЦЕСС_ЗАПУЩЕН", "ПРОЦЕСС_ЗАВЕРШЕН", "ФАЙЛ_ИЗМЕНЕН", 
                      "ФАЙЛ_СОЗДАН", "ФАЙЛ_УДАЛЕН", "ФАЙЛ_ПЕРЕМЕЩЕН", "СЕТЕВОЕ_СОЕДИНЕНИЕ", "СИСТЕМА"]
        event_combo = ttk.Combobox(row1, textvariable=self.event_type_var, values=event_types, state="readonly")
        event_combo.pack(side="left", padx=5)
        event_combo.set("ВСЕ")
        
        ttk.Label(row1, text="Пользователь:").pack(side="left", padx=5)
        self.user_var = tk.StringVar()
        ttk.Entry(row1, textvariable=self.user_var, width=15).pack(side="left", padx=5)
        
        ttk.Label(row1, text="Важность:").pack(side="left", padx=5)
        self.severity_var = tk.StringVar()
        severity_combo = ttk.Combobox(row1, textvariable=self.severity_var, 
                                    values=["ВСЕ", "ИНФО", "ПРЕДУПРЕЖДЕНИЕ", "ОШИБКА"], state="readonly")
        severity_combo.pack(side="left", padx=5)
        severity_combo.set("ВСЕ")
        
        # вторая строка фильтров
        row2 = ttk.Frame(filter_frame)
        row2.pack(fill="x", padx=5, pady=2)
        
        ttk.Label(row2, text="Директория:").pack(side="left", padx=5)
        self.directory_var = tk.StringVar()
        ttk.Entry(row2, textvariable=self.directory_var, width=20).pack(side="left", padx=5)
        
        ttk.Label(row2, text="Дата с:").pack(side="left", padx=5)
        self.date_from_var = tk.StringVar()
        ttk.Entry(row2, textvariable=self.date_from_var, width=12).pack(side="left", padx=5)
        ttk.Label(row2, text="(ГГГГ-ММ-ДД)").pack(side="left")
        
        ttk.Label(row2, text="Дата по:").pack(side="left", padx=5)
        self.date_to_var = tk.StringVar()
        ttk.Entry(row2, textvariable=self.date_to_var, width=12).pack(side="left", padx=5)
        ttk.Label(row2, text="(ГГГГ-ММ-ДД)").pack(side="left")
        
        # третья строка с кнопками
        row3 = ttk.Frame(filter_frame)
        row3.pack(fill="x", padx=5, pady=2)
        
        ttk.Button(row3, text="Применить фильтры", command=self.apply_filters).pack(side="left", padx=5)
        ttk.Button(row3, text="Сбросить фильтры", command=self.clear_filters).pack(side="left", padx=5)
        ttk.Button(row3, text="Обновить", command=self.refresh_events).pack(side="left", padx=5)
        
        # таблица событий
        table_frame = ttk.Frame(parent)
        table_frame.pack(fill="both", expand=True, padx=5, pady=5)
        
        columns = ("ID", "Время", "Тип события", "Пользователь", "Процесс", "Файл", "Сеть", "Детали", "Важность")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=20)
        
        # настройка колонок
        column_widths = [50, 150, 120, 80, 100, 200, 120, 250, 80]
        for col, width in zip(columns, column_widths):
            self.tree.heading(col, text=col)
            self.tree.column(col, width=width)
        
        # скроллбары для таблицы
        v_scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        h_scrollbar = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=v_scrollbar.set, xscrollcommand=h_scrollbar.set)
        
        self.tree.pack(side="left", fill="both", expand=True)
        v_scrollbar.pack(side="right", fill="y")
        h_scrollbar.pack(side="bottom", fill="x")
        
        # контекстное меню для таблицы
        self.context_menu = tk.Menu(self.tree, tearoff=0)
        self.context_menu.add_command(label="Копировать детали", command=self.copy_event_details)
        self.tree.bind("<Button-3>", self.show_context_menu)

    def setup_audit_log_tab(self, parent):
        """вкладка для просмотра журнала аудита"""
        # панель управления
        control_frame = ttk.Frame(parent)
        control_frame.pack(fill="x", padx=5, pady=5)
        
        ttk.Button(control_frame, text="Обновить журнал", command=self.load_audit_log).pack(side="left", padx=5)
        ttk.Button(control_frame, text="Экспорт журнала", command=self.export_audit_log).pack(side="left", padx=5)
        ttk.Button(control_frame, text="Очистить журнал", command=self.clear_audit_log).pack(side="left", padx=5)
        
        # фильтры для журнала
        ttk.Label(control_frame, text="Тип:").pack(side="left", padx=5)
        self.log_event_type_var = tk.StringVar()
        log_event_types = ["ВСЕ", "ПРОЦЕСС_ЗАПУЩЕН", "ПРОЦЕСС_ЗАВЕРШЕН", "ФАЙЛ_ИЗМЕНЕН", 
                          "ФАЙЛ_СОЗДАН", "ФАЙЛ_УДАЛЕН", "ФАЙЛ_ПЕРЕМЕЩЕН", "СЕТЕВОЕ_СОЕДИНЕНИЕ", "СИСТЕМА"]
        log_event_combo = ttk.Combobox(control_frame, textvariable=self.log_event_type_var, 
                                      values=log_event_types, state="readonly", width=15)
        log_event_combo.pack(side="left", padx=5)
        log_event_combo.set("ВСЕ")
        
        # область для отображения журнала аудита
        self.audit_log_text = scrolledtext.ScrolledText(parent, height=30, width=100)
        self.audit_log_text.pack(fill="both", expand=True, padx=5, pady=5)
        
        # загрузка начального журнала
        self.load_audit_log()

    def setup_alerts_tab(self, parent):
        # настройки email
        email_frame = ttk.LabelFrame(parent, text="Настройки email отчетов")
        email_frame.pack(fill="x", padx=5, pady=5)
        
        ttk.Label(email_frame, text="SMTP сервер:").grid(row=0, column=0, sticky="w", padx=5, pady=2)
        self.smtp_server = ttk.Entry(email_frame, width=30)
        self.smtp_server.grid(row=0, column=1, padx=5, pady=2)
        self.smtp_server.insert(0, self.config.get('Email', 'smtp_server'))
        
        ttk.Label(email_frame, text="Порт:").grid(row=1, column=0, sticky="w", padx=5, pady=2)
        self.smtp_port = ttk.Entry(email_frame, width=10)
        self.smtp_port.grid(row=1, column=1, sticky="w", padx=5, pady=2)
        self.smtp_port.insert(0, self.config.get('Email', 'smtp_port'))
        
        ttk.Label(email_frame, text="Email от:").grid(row=2, column=0, sticky="w", padx=5, pady=2)
        self.email_from = ttk.Entry(email_frame, width=30)
        self.email_from.grid(row=2, column=1, padx=5, pady=2)
        self.email_from.insert(0, self.config.get('Email', 'email_from'))
        
        ttk.Label(email_frame, text="Email кому:").grid(row=3, column=0, sticky="w", padx=5, pady=2)
        self.email_to = ttk.Entry(email_frame, width=30)
        self.email_to.grid(row=3, column=1, padx=5, pady=2)
        self.email_to.insert(0, self.config.get('Email', 'email_to'))
        
        ttk.Label(email_frame, text="Пароль приложения:").grid(row=4, column=0, sticky="w", padx=5, pady=2)
        self.email_password = ttk.Entry(email_frame, show="*", width=30)
        self.email_password.grid(row=4, column=1, padx=5, pady=2)
        self.email_password.insert(0, self.config.get('Email', 'email_password'))
        
        # информация о настройке gmail
        info_text = ("Для Gmail:\n"
                    "1. Включите двухфакторную аутентификацию\n"
                    "2. Создайте пароль приложения в настройках аккаунта Google\n"
                    "3. Используйте этот пароль вместо обычного пароля")
        info_label = ttk.Label(email_frame, text=info_text, foreground="blue", font=("Arial", 9))
        info_label.grid(row=5, column=0, columnspan=2, sticky="w", padx=5, pady=5)
        
        ttk.Button(email_frame, text="Сохранить настройки", command=self.save_email_settings).grid(row=6, column=1, pady=5)
        ttk.Button(email_frame, text="Тест подключения", command=self.test_email_connection).grid(row=6, column=0, pady=5)
        
        # кнопки отправки отчетов
        report_buttons_frame = ttk.LabelFrame(parent, text="Отправка отчетов")
        report_buttons_frame.pack(fill="x", padx=5, pady=5)
        
        ttk.Button(report_buttons_frame, text="Отправить отчет безопасности", 
                  command=lambda: self.send_email_report("security")).pack(side="left", padx=5, pady=5)
        ttk.Button(report_buttons_frame, text="Отправить полный отчет", 
                  command=lambda: self.send_email_report("full")).pack(side="left", padx=5, pady=5)

    def setup_reports_tab(self, parent):
        report_frame = ttk.Frame(parent)
        report_frame.pack(fill="both", expand=True, padx=5, pady=5)
        
        # панель выбора временного промежутка
        time_frame = ttk.LabelFrame(report_frame, text="Временной промежуток отчета")
        time_frame.pack(fill="x", padx=5, pady=5)
        
        # первая строка - выбор типа отчета
        row1 = ttk.Frame(time_frame)
        row1.pack(fill="x", padx=5, pady=2)
        
        self.report_time_type = tk.StringVar(value="all")
        ttk.Radiobutton(row1, text="Весь период", variable=self.report_time_type, 
                       value="all").pack(side="left", padx=5)
        ttk.Radiobutton(row1, text="Выбрать период", variable=self.report_time_type, 
                       value="custom").pack(side="left", padx=5)
        
        # вторая строка - поля для выбора дат
        row2 = ttk.Frame(time_frame)
        row2.pack(fill="x", padx=5, pady=2)
        
        ttk.Label(row2, text="Дата с:").pack(side="left", padx=5)
        self.report_date_from = ttk.Entry(row2, width=12)
        self.report_date_from.pack(side="left", padx=5)
        self.report_date_from.insert(0, (get_moscow_time() - timedelta(days=7)).strftime('%Y-%m-%d'))
        
        ttk.Label(row2, text="Дата по:").pack(side="left", padx=5)
        self.report_date_to = ttk.Entry(row2, width=12)
        self.report_date_to.pack(side="left", padx=5)
        self.report_date_to.insert(0, get_moscow_time().strftime('%Y-%m-%d'))
        
        ttk.Label(row2, text="(ГГГГ-ММ-ДД)").pack(side="left", padx=5)
        
        # кнопки генерации отчетов
        button_frame = ttk.Frame(report_frame)
        button_frame.pack(fill="x", pady=5)
        
        ttk.Button(button_frame, text="Статистика событий", 
                  command=self.generate_event_stats).pack(side="left", padx=5)
        ttk.Button(button_frame, text="Отчет безопасности", 
                  command=self.generate_security_report).pack(side="left", padx=5)
        ttk.Button(button_frame, text="Сохранить отчет", 
                  command=self.save_report).pack(side="left", padx=5)
        
        # область для отображения отчетов
        self.report_text = scrolledtext.ScrolledText(report_frame, height=30, width=100)
        self.report_text.pack(fill="both", expand=True, padx=5, pady=5)

    def setup_settings_tab(self, parent):
        settings_frame = ttk.Frame(parent)
        settings_frame.pack(fill="both", expand=True, padx=5, pady=5)
        
        # настройки мониторинга
        monitor_frame = ttk.LabelFrame(settings_frame, text="Настройки мониторинга")
        monitor_frame.pack(fill="x", padx=5, pady=5)
        
        self.monitor_files_var = tk.BooleanVar(value=self.config.get('Monitoring', 'monitor_files') == 'True')
        ttk.Checkbutton(monitor_frame, text="Мониторинг файловой системы", 
                       variable=self.monitor_files_var).pack(anchor="w", padx=5, pady=2)
        
        self.monitor_processes_var = tk.BooleanVar(value=self.config.get('Monitoring', 'monitor_processes') == 'True')
        ttk.Checkbutton(monitor_frame, text="Мониторинг процессов", 
                       variable=self.monitor_processes_var).pack(anchor="w", padx=5, pady=2)
        
        self.monitor_network_var = tk.BooleanVar(value=self.config.get('Monitoring', 'monitor_network') == 'True')
        ttk.Checkbutton(monitor_frame, text="Мониторинг сети", 
                       variable=self.monitor_network_var).pack(anchor="w", padx=5, pady=2)
        
        ttk.Label(monitor_frame, text="Отслеживаемые директории (JSON):").pack(anchor="w", padx=5, pady=2)
        self.watched_dirs = tk.Text(monitor_frame, height=4, width=60)
        self.watched_dirs.pack(fill="x", padx=5, pady=2)
        self.watched_dirs.insert("1.0", self.config.get('Monitoring', 'watched_dirs'))
        
        # настройки базы данных
        db_frame = ttk.LabelFrame(settings_frame, text="Настройки базы данных")
        db_frame.pack(fill="x", padx=5, pady=5)
        
        ttk.Label(db_frame, text="Макс. размер БД (МБ):").pack(anchor="w", padx=5, pady=2)
        self.max_db_size = ttk.Entry(db_frame, width=10)
        self.max_db_size.pack(anchor="w", padx=5, pady=2)
        self.max_db_size.insert(0, self.config.get('Database', 'max_size_mb'))
        
        ttk.Button(settings_frame, text="Сохранить настройки", command=self.save_settings).pack(pady=10)
        ttk.Button(settings_frame, text="Экспорт событий", command=self.export_events).pack(pady=5)

    def get_time_filter(self):
        """получение sql фильтра по времени в зависимости от выбора пользователя"""
        if self.report_time_type.get() == "all":
            return "", []
        
        date_from = self.report_date_from.get().strip()
        date_to = self.report_date_to.get().strip()
        
        if not date_from or not date_to:
            messagebox.showwarning("Предупреждение", "Заполните обе даты для выбранного периода")
            return None, None
        
        try:
            # проверяем корректность дат
            datetime.strptime(date_from, '%Y-%m-%d')
            datetime.strptime(date_to, '%Y-%m-%d')
            
            filter_sql = " AND timestamp >= ? AND timestamp <= ?"
            params = [f"{date_from} 00:00:00", f"{date_to} 23:59:59"]
            return filter_sql, params
        except ValueError:
            messagebox.showerror("Ошибка", "Неверный формат даты. Используйте ГГГГ-ММ-ДД")
            return None, None

    def load_audit_log(self):
        """загрузка журнала аудита"""
        try:
            # определяем фильтр по типу события
            event_type_filter = ""
            if self.log_event_type_var.get() and self.log_event_type_var.get() != "ВСЕ":
                event_type_filter = f" AND event_type = '{self.log_event_type_var.get()}'"

            query = f"SELECT * FROM events WHERE 1=1 {event_type_filter} ORDER BY timestamp DESC LIMIT 500"
            result = self.auditor.database.execute_query(query, fetch=True)

            self.audit_log_text.delete(1.0, tk.END)

            if result:
                for row in result:
                    # конвертируем время в московское
                    timestamp = row[1]
                    try:
                        utc_time = datetime.strptime(timestamp, '%Y-%m-%d %H:%M:%S')
                        utc_time = pytz.utc.localize(utc_time)
                        moscow_time = utc_time.astimezone(MOSCOW_TZ)
                        timestamp = moscow_time.strftime('%Y-%m-%d %H:%M:%S')
                    except:
                        pass

                    # форматируем запись для журнала
                    log_entry = f"[{timestamp}] [{row[8]}] {row[2]}"
                    if row[3]:  # пользователь
                        log_entry += f" | Пользователь: {row[3]}"
                    if row[4]:  # процесс
                        log_entry += f" | Процесс: {row[4]}"
                    if row[5]:  # файл
                        log_entry += f" | Файл: {row[5]}"
                    if row[6]:  # сеть
                        log_entry += f" | Сеть: {row[6]}"
                    if row[7]:  # детали
                        log_entry += f" | {row[7]}"

                    self.audit_log_text.insert(tk.END, log_entry + "\n")

                self.status_var.set(f"Загружено записей журнала: {len(result)}")
            else:
                self.audit_log_text.insert(tk.END, "Записи журнала отсутствуют")
                self.status_var.set("Журнал пуст")

        except Exception as e:
            self.audit_log_text.delete(1.0, tk.END)
            self.audit_log_text.insert(tk.END, f"Ошибка загрузки журнала: {e}")
            logging.error(f"Ошибка загрузки журнала аудита: {e}")

    def export_audit_log(self):
        """экспорт журнала аудита"""
        filename = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("Log files", "*.log"), ("Text files", "*.txt"), ("All files", "*.*")]
        )
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(self.audit_log_text.get(1.0, tk.END))
                messagebox.showinfo("Успех", f"Журнал экспортирован в {filename}")
            except Exception as e:
                messagebox.showerror("Ошибка", f"Не удалось экспортировать журнал: {e}")

    def clear_audit_log(self):
        """очистка журнала аудита"""
        if messagebox.askyesno("Подтверждение", "Вы уверены, что хотите очистить весь журнал аудита?"):
            try:
                self.auditor.database.execute_query("DELETE FROM events")
                self.load_audit_log()
                messagebox.showinfo("Успех", "Журнал аудита очищен")
            except Exception as e:
                messagebox.showerror("Ошибка", f"Не удалось очистить журнал: {e}")

    def apply_filters(self):
        query = "SELECT * FROM events WHERE 1=1"
        params = []

        if self.event_type_var.get() and self.event_type_var.get() != "ВСЕ":
            query += " AND event_type = ?"
            params.append(self.event_type_var.get())

        if self.user_var.get():
            query += " AND user LIKE ?"
            params.append(f"%{self.user_var.get()}%")

        if self.severity_var.get() and self.severity_var.get() != "ВСЕ":
            query += " AND severity = ?"
            params.append(self.severity_var.get())

        if self.directory_var.get():
            query += " AND file_path LIKE ?"
            params.append(f"{self.directory_var.get()}%")

        if self.date_from_var.get():
            query += " AND timestamp >= ?"
            params.append(f"{self.date_from_var.get()} 00:00:00")

        if self.date_to_var.get():
            query += " AND timestamp <= ?"
            params.append(f"{self.date_to_var.get()} 23:59:59")

        query += " ORDER BY timestamp DESC LIMIT 1000"

        self.load_events(query, params)

    def load_events(self, query, params=None):
        for item in self.tree.get_children():
            self.tree.delete(item)

        try:
            result = self.auditor.database.execute_query(query, params or [], fetch=True)
            if result:
                for row in result:
                    # конвертируем время в московское
                    if row[1]:  # timestamp
                        try:
                            utc_time = datetime.strptime(row[1], '%Y-%m-%d %H:%M:%S')
                            utc_time = pytz.utc.localize(utc_time)
                            moscow_time = utc_time.astimezone(MOSCOW_TZ)
                            row_list = list(row)
                            row_list[1] = moscow_time.strftime('%Y-%m-%d %H:%M:%S')
                            row = tuple(row_list)
                        except:
                            pass
                    self.tree.insert("", "end", values=row)

            self.status_var.set(f"Загружено событий: {len(self.tree.get_children())}")
        except Exception as e:
            logging.error(f"Ошибка загрузки событий: {e}")
            self.status_var.set(f"Ошибка загрузки: {e}")

    def clear_filters(self):
        self.event_type_var.set("ВСЕ")
        self.user_var.set("")
        self.severity_var.set("ВСЕ")
        self.directory_var.set("")
        self.date_from_var.set("")
        self.date_to_var.set("")
        self.apply_filters()

    def refresh_events(self):
        self.apply_filters()

    def show_context_menu(self, event):
        self.context_menu.post(event.x_root, event.y_root)

    def copy_event_details(self):
        selected = self.tree.selection()
        if selected:
            item = self.tree.item(selected[0])
            details = "\t".join(str(x) for x in item['values'])
            self.root.clipboard_clear()
            self.root.clipboard_append(details)

    def save_email_settings(self):
        self.config.config.set('Email', 'smtp_server', self.smtp_server.get())
        self.config.config.set('Email', 'smtp_port', self.smtp_port.get())
        self.config.config.set('Email', 'email_from', self.email_from.get())
        self.config.config.set('Email', 'email_to', self.email_to.get())
        self.config.config.set('Email', 'email_password', self.email_password.get())

        with open(self.config.config_file, 'w') as f:
            self.config.config.write(f)

        messagebox.showinfo("Успех", "Настройки email сохранены!")

    def test_email_connection(self):
        """тестирование подключения к smtp серверу"""
        try:
            # создаем безопасное соединение
            context = ssl.create_default_context()

            with smtplib.SMTP(self.smtp_server.get(), int(self.smtp_port.get())) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()

                # пытаемся войти в систему
                server.login(self.email_from.get(), self.email_password.get())

            messagebox.showinfo("Успех", "Подключение к SMTP серверу успешно!")

        except smtplib.SMTPAuthenticationError:
            messagebox.showerror("Ошибка аутентификации", 
                               "Неверный email или пароль.\n\n"
                               "Для Gmail:\n"
                               "1. Убедитесь, что включена двухфакторная аутентификация\n"
                               "2. Используйте пароль приложения, а не обычный пароль\n"
                               "3. Пароль приложения можно создать в настройках аккаунта Google")
        except Exception as e:
            messagebox.showerror("Ошибка подключения", f"Не удалось подключиться к SMTP серверу: {str(e)}")

    def send_email_report(self, report_type):
        """отправка отчета по email"""
        if not all([self.smtp_server.get(), self.email_from.get(), self.email_to.get(), self.email_password.get()]):
            messagebox.showerror("Ошибка", "Заполните все настройки email")
            return

        # создаем временные файлы для вложений
        attachments = []

        try:
            # генерируем отчет в зависимости от типа
            if report_type == "security":
                subject = "Отчет безопасности - Системный аудит"
                report_text, chart_file = self.generate_security_report_for_email()
            elif report_type == "full":
                subject = "Полный отчет - Системный аудит"
                report_text, chart_file = self.generate_full_report_for_email()

            # создаем письмо
            msg = MIMEMultipart()
            msg['Subject'] = subject
            msg['From'] = self.email_from.get()
            msg['To'] = self.email_to.get()

            # текст письма
            msg.attach(MIMEText(report_text, 'plain', 'utf-8'))

            # добавляем график как вложение если есть
            if chart_file and os.path.exists(chart_file):
                with open(chart_file, 'rb') as f:
                    part = MIMEBase('application', 'octet-stream')
                    part.set_payload(f.read())
                    encoders.encode_base64(part)
                    part.add_header('Content-Disposition', f'attachment; filename="{os.path.basename(chart_file)}"')
                    msg.attach(part)
                attachments.append(chart_file)

            # создаем безопасное соединение и отправляем
            context = ssl.create_default_context()

            with smtplib.SMTP(self.smtp_server.get(), int(self.smtp_port.get())) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
                server.login(self.email_from.get(), self.email_password.get())
                server.send_message(msg)

            messagebox.showinfo("Успех", "Отчет успешно отправлен!")

        except smtplib.SMTPAuthenticationError:
            messagebox.showerror("Ошибка аутентификации", 
                               "Неверный email или пароль.\n\n"
                               "Для Gmail:\n"
                               "1. Убедитесь, что включена двухфакторная аутентификация\n"
                               "2. Используйте пароль приложения, а не обычный пароль\n"
                               "3. Пароль приложения можно создать в настройках аккаунта Google")
        except Exception as e:
            messagebox.showerror("Ошибка отправки", f"Не удалось отправить отчет: {str(e)}")
        finally:
            # удаляем временные файлы
            for attachment in attachments:
                try:
                    os.remove(attachment)
                except:
                    pass

    def generate_security_report_for_email(self):
        """генерация отчета безопасности для email"""
        # получаем фильтр по времени
        time_filter, time_params = self.get_time_filter()
        if time_filter is None:
            return "", None

        base_query = '''
            SELECT * FROM events 
            WHERE (severity = 'ПРЕДУПРЕЖДЕНИЕ' OR event_type IN ('ФАЙЛ_ИЗМЕНЕН', 'СЕТЕВОЕ_СОЕДИНЕНИЕ'))
        '''
        security_events = self.auditor.database.execute_query(
            base_query + time_filter + " ORDER BY timestamp DESC LIMIT 50", 
            time_params, fetch=True
        )

        sensitive_access = self.auditor.database.execute_query('''
            SELECT * FROM events 
            WHERE (file_path LIKE '%/etc/passwd%' OR file_path LIKE '%/etc/shadow%' 
            OR file_path LIKE '%/etc/sudoers%' OR file_path LIKE '%/etc/gshadow%')
        ''' + time_filter + " ORDER BY timestamp DESC", time_params, fetch=True)

        # генерация графика
        chart_file = self.generate_security_chart(security_events, sensitive_access)

        # формирование текста отчета
        report = "ОТЧЕТ БЕЗОПАСНОСТИ\n"
        report += "=" * 50 + "\n\n"
        report += f"Сгенерирован: {get_moscow_time().strftime('%Y-%m-%d %H:%M:%S')}\n"

        # добавляем информацию о периоде отчета
        if self.report_time_type.get() == "custom":
            report += f"Период: с {self.report_date_from.get()} по {self.report_date_to.get()}\n"
        else:
            report += "Период: весь доступный период\n"
        report += "\n"

        report += f"Критических событий: {len(security_events)}\n"
        report += f"Доступ к важным файлам: {len(sensitive_access)}\n\n"

        report += "Последние события безопасности:\n"
        for event in security_events[:10]:
            try:
                utc_time = datetime.strptime(event[1], '%Y-%m-%d %H:%M:%S')
                utc_time = pytz.utc.localize(utc_time)
                moscow_time = utc_time.astimezone(MOSCOW_TZ)
                time_str = moscow_time.strftime('%Y-%m-%d %H:%M:%S')
            except:
                time_str = event[1]
            report += f"  {time_str} - {event[2]} - {event[7]}\n"

        return report, chart_file

    def generate_full_report_for_email(self):
        """генерация полного отчета для email"""
        # получаем фильтр по времени
        time_filter, time_params = self.get_time_filter()
        if time_filter is None:
            return "", None

        # статистика по типам событий
        event_types_data = self.auditor.database.execute_query(
            "SELECT event_type, COUNT(*) FROM events WHERE 1=1" + time_filter + " GROUP BY event_type ORDER BY COUNT(*) DESC", 
            time_params, fetch=True
        )

        # генерация графика
        chart_file = self.generate_event_chart_for_email(event_types_data)

        # формирование текста отчета
        report = "ПОЛНЫЙ ОТЧЕТ СИСТЕМНОГО АУДИТА\n"
        report += "=" * 50 + "\n\n"
        report += f"Сгенерирован: {get_moscow_time().strftime('%Y-%m-%d %H:%M:%S')}\n"

        # добавляем информацию о периоде отчета
        if self.report_time_type.get() == "custom":
            report += f"Период: с {self.report_date_from.get()} по {self.report_date_to.get()}\n"
        else:
            report += "Период: весь доступный период\n"
        report += "\n"

        report += "Статистика по типам событий:\n"
        for event_type, count in event_types_data:
            report += f"  {event_type}: {count} событий\n"

        # общая статистика
        total_events = self.auditor.database.execute_query(
            "SELECT COUNT(*) FROM events WHERE 1=1" + time_filter, time_params, fetch=True
        )[0][0]

        warning_events = self.auditor.database.execute_query(
            "SELECT COUNT(*) FROM events WHERE severity = 'ПРЕДУПРЕЖДЕНИЕ'" + time_filter, time_params, fetch=True
        )[0][0]

        report += f"\nОбщая статистика:\n"
        report += f"  Всего событий: {total_events}\n"
        report += f"  Предупреждений: {warning_events}\n"
        report += f"  Уровень безопасности: {'ВЫСОКИЙ' if warning_events < 10 else 'СРЕДНИЙ' if warning_events < 50 else 'НИЗКИЙ'}\n"

        return report, chart_file

    def generate_security_chart(self, security_events, sensitive_access):
        """генерация графика безопасности"""
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))

        # график 1: типы security событий
        security_types = {}
        for event in security_events:
            event_type = event[2]
            security_types[event_type] = security_types.get(event_type, 0) + 1

        if security_types:
            colors = ['#ff6b6b', '#ffa726', '#66bb6a', '#42a5f5', '#ab47bc']
            ax1.bar(security_types.keys(), security_types.values(), color=colors[:len(security_types)])
            ax1.set_title("Типы security событий", fontweight='bold')
            ax1.set_ylabel("Количество")
            ax1.tick_params(axis='x', rotation=45)

            # добавляем значения на столбцы
            for i, (event_type, count) in enumerate(security_types.items()):
                ax1.text(i, count + 0.1, str(count), ha='center', va='bottom')

        # график 2: доступ к чувствительным файлам по времени
        if sensitive_access:
            dates = {}
            for event in sensitive_access:
                date = event[1][:10]  # берем только дату
                dates[date] = dates.get(date, 0) + 1

            # берем последние 7 дат для лучшей читаемости
            sorted_dates = sorted(dates.items(), key=lambda x: x[0])[-7:]
            if sorted_dates:
                dates_dict = dict(sorted_dates)
                ax2.bar(dates_dict.keys(), dates_dict.values(), color='#ffa726')
                ax2.set_title("Доступ к важным файлам", fontweight='bold')
                ax2.set_ylabel("Количество")
                ax2.tick_params(axis='x', rotation=45)

        plt.tight_layout()

        # сохраняем во временный файл
        temp_file = tempfile.mktemp(suffix='.png')
        plt.savefig(temp_file, dpi=300, bbox_inches='tight')
        plt.close()

        return temp_file

    def generate_event_chart_for_email(self, event_types_data):
        """генерация графика событий для email"""
        if not event_types_data:
            return None

        fig, ax = plt.subplots(figsize=(10, 6))
        event_types = [x[0] for x in event_types_data]
        counts = [x[1] for x in event_types_data]

        colors = ['#42a5f5', '#66bb6a', '#ffa726', '#ef5350', '#ab47bc', '#26c6da', '#7e57c2']
        bars = ax.bar(event_types, counts, color=colors[:len(event_types)])
        ax.set_title("Статистика событий по типам", fontsize=14, fontweight='bold')
        ax.set_xlabel("Типы событий")
        ax.set_ylabel("Количество событий")

        for bar, count in zip(bars, counts):
            height = bar.get_height()
            ax.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                   f'{count}', ha='center', va='bottom')

        plt.xticks(rotation=45, ha='right')
        plt.tight_layout()

        # сохраняем во временный файл
        temp_file = tempfile.mktemp(suffix='.png')
        plt.savefig(temp_file, dpi=300, bbox_inches='tight')
        plt.close()

        return temp_file

    def generate_event_stats(self):
        try:
            # получаем фильтр по времени
            time_filter, time_params = self.get_time_filter()
            if time_filter is None:
                return

            # сбор данных для отчета
            event_types_data = self.auditor.database.execute_query(
                "SELECT event_type, COUNT(*) FROM events WHERE 1=1" + time_filter + " GROUP BY event_type ORDER BY COUNT(*) DESC", 
                time_params, fetch=True
            )

            users_data = self.auditor.database.execute_query(
                "SELECT user, COUNT(*) FROM events WHERE user != ''" + time_filter + " GROUP BY user ORDER BY COUNT(*) DESC LIMIT 10", 
                time_params, fetch=True
            )

            severity_data = self.auditor.database.execute_query(
                "SELECT severity, COUNT(*) FROM events WHERE 1=1" + time_filter + " GROUP BY severity", 
                time_params, fetch=True
            )

            # общая статистика
            total_events = self.auditor.database.execute_query(
                "SELECT COUNT(*) FROM events WHERE 1=1" + time_filter, time_params, fetch=True
            )[0][0]

            # генерация графика
            self.generate_event_chart(event_types_data)

            # формирование текстового отчета
            report = "ОТЧЕТ ПО СТАТИСТИКЕ СОБЫТИЙ\n"
            report += "=" * 50 + "\n\n"
            report += f"Сгенерирован: {get_moscow_time().strftime('%Y-%m-%d %H:%M:%S')}\n"

            # добавляем информацию о периоде отчета
            if self.report_time_type.get() == "custom":
                report += f"Период: с {self.report_date_from.get()} по {self.report_date_to.get()}\n"
            else:
                report += "Период: весь доступный период\n"
            report += "\n"

            report += f"Всего событий за период: {total_events}\n\n"

            report += "Статистика по типам событий:\n"
            for event_type, count in event_types_data:
                percentage = (count / total_events * 100) if total_events > 0 else 0
                report += f"  {event_type}: {count} событий ({percentage:.1f}%)\n"

            report += "\nТоп пользователей по активности:\n"
            for user, count in users_data:
                report += f"  {user}: {count} событий\n"

            report += "\nРаспределение по важности:\n"
            for severity, count in severity_data:
                percentage = (count / total_events * 100) if total_events > 0 else 0
                report += f"  {severity}: {count} событий ({percentage:.1f}%)\n"

            self.report_text.delete(1.0, tk.END)
            self.report_text.insert(1.0, report)

            # сохраняем данные отчета для возможного сохранения
            self.current_report_data = {
                'type': 'statistics',
                'text': report,
                'chart_data': event_types_data,
                'time_period': 'custom' if self.report_time_type.get() == "custom" else 'all'
            }

        except Exception as e:
            logging.error(f"Ошибка генерации статистики: {e}")
            messagebox.showerror("Ошибка", f"Не удалось сгенерировать отчет: {e}")

    def generate_event_chart(self, event_types_data):
        """генерация графика статистики событий"""
        if not event_types_data:
            return

        fig, ax = plt.subplots(figsize=(10, 6))
        event_types = [x[0] for x in event_types_data]
        counts = [x[1] for x in event_types_data]

        colors = ['#42a5f5', '#66bb6a', '#ffa726', '#ef5350', '#ab47bc', '#26c6da', '#7e57c2']
        bars = ax.bar(event_types, counts, color=colors[:len(event_types)])
        ax.set_title("Статистика событий по типам", fontsize=14, fontweight='bold')
        ax.set_xlabel("Типы событий")
        ax.set_ylabel("Количество событий")

        # добавляем значения на столбцы
        for bar, count in zip(bars, counts):
            height = bar.get_height()
            ax.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                   f'{count}', ha='center', va='bottom')

        plt.xticks(rotation=45, ha='right')
        plt.tight_layout()

        # отображение в отдельном окне
        chart_window = tk.Toplevel(self.root)
        chart_window.title("График статистики событий")
        chart_window.geometry("800x600")

        # кнопка сохранения графика
        save_btn = ttk.Button(chart_window, text="Сохранить график", 
                             command=lambda: self.save_chart(fig))
        save_btn.pack(pady=5)

        canvas = FigureCanvasTkAgg(fig, chart_window)
        canvas.get_tk_widget().pack(fill="both", expand=True)
        canvas.draw()

    def save_chart(self, fig):
        """сохранение графика в файл"""
        filename = filedialog.asksaveasfilename(
            defaultextension=".png",
            filetypes=[("PNG files", "*.png"), ("PDF files", "*.pdf"), ("All files", "*.*")]
        )
        if filename:
            try:
                fig.savefig(filename, dpi=300, bbox_inches='tight')
                messagebox.showinfo("Успех", f"График сохранен в {filename}")
            except Exception as e:
                messagebox.showerror("Ошибка", f"Не удалось сохранить график: {e}")

    def generate_security_report(self):
        try:
            # получаем фильтр по времени
            time_filter, time_params = self.get_time_filter()
            if time_filter is None:
                return

            # сбор данных для отчета безопасности
            security_events = self.auditor.database.execute_query('''
                SELECT * FROM events 
                WHERE (severity = 'ПРЕДУПРЕЖДЕНИЕ' OR event_type IN ('ФАЙЛ_ИЗМЕНЕН', 'СЕТЕВОЕ_СОЕДИНЕНИЕ'))
            ''' + time_filter + " ORDER BY timestamp DESC LIMIT 50", time_params, fetch=True)

            sensitive_access = self.auditor.database.execute_query('''
                SELECT * FROM events 
                WHERE (file_path LIKE '%/etc/passwd%' OR file_path LIKE '%/etc/shadow%' 
                OR file_path LIKE '%/etc/sudoers%' OR file_path LIKE '%/etc/gshadow%')
            ''' + time_filter + " ORDER BY timestamp DESC", time_params, fetch=True)

            root_activities = self.auditor.database.execute_query('''
                SELECT * FROM events 
                WHERE user = 'root'
            ''' + time_filter + " ORDER BY timestamp DESC LIMIT 20", time_params, fetch=True)

            # общая статистика
            total_events = self.auditor.database.execute_query(
                "SELECT COUNT(*) FROM events WHERE 1=1" + time_filter, time_params, fetch=True
            )[0][0]

            # формирование отчета
            report = "ОТЧЕТ БЕЗОПАСНОСТИ\n"
            report += "=" * 50 + "\n\n"
            report += f"Сгенерирован: {get_moscow_time().strftime('%Y-%m-%d %H:%M:%S')}\n"

            # добавляем информацию о периоде отчета
            if self.report_time_type.get() == "custom":
                report += f"Период: с {self.report_date_from.get()} по {self.report_date_to.get()}\n"
            else:
                report += "Период: весь доступный период\n"
            report += "\n"

            report += f"Всего событий за период: {total_events}\n"
            report += f"Критических событий: {len(security_events)}\n"
            report += f"Доступ к важным файлам: {len(sensitive_access)}\n"
            report += f"Активность root: {len(root_activities)}\n\n"

            # оценка уровня безопасности
            security_score = 100
            if len(security_events) > 50:
                security_score -= 40
            elif len(security_events) > 20:
                security_score -= 20

            if len(sensitive_access) > 10:
                security_score -= 30
            elif len(sensitive_access) > 5:
                security_score -= 15

            security_level = "ВЫСОКИЙ" if security_score >= 80 else "СРЕДНИЙ" if security_score >= 60 else "НИЗКИЙ"
            report += f"ОЦЕНКА БЕЗОПАСНОСТИ: {security_level} ({security_score}/100)\n\n"

            report += "Последние события безопасности:\n"
            for event in security_events[:15]:  # показываем больше событий
                # конвертируем время
                try:
                    utc_time = datetime.strptime(event[1], '%Y-%m-%d %H:%M:%S')
                    utc_time = pytz.utc.localize(utc_time)
                    moscow_time = utc_time.astimezone(MOSCOW_TZ)
                    time_str = moscow_time.strftime('%Y-%m-%d %H:%M:%S')
                except:
                    time_str = event[1]

                report += f"  {time_str} - {event[2]} пользователем {event[3]} - {event[7]}\n"

            report += f"\nДоступ к важным файлам: {len(sensitive_access)} событий\n"
            for event in sensitive_access[:10]:
                try:
                    utc_time = datetime.strptime(event[1], '%Y-%m-%d %H:%M:%S')
                    utc_time = pytz.utc.localize(utc_time)
                    moscow_time = utc_time.astimezone(MOSCOW_TZ)
                    time_str = moscow_time.strftime('%Y-%m-%d %H:%M:%S')
                except:
                    time_str = event[1]

                report += f"  {time_str} - {event[2]} пользователем {event[3]} - {event[5]}\n"

            report += f"\nАктивность root: {len(root_activities)} событий\n"
            for event in root_activities[:10]:
                try:
                    utc_time = datetime.strptime(event[1], '%Y-%m-%d %H:%M:%S')
                    utc_time = pytz.utc.localize(utc_time)
                    moscow_time = utc_time.astimezone(MOSCOW_TZ)
                    time_str = moscow_time.strftime('%Y-%m-%d %H:%M:%S')
                except:
                    time_str = event[1]

                report += f"  {time_str} - {event[2]} - {event[7]}\n"

            self.report_text.delete(1.0, tk.END)
            self.report_text.insert(1.0, report)

            # сохраняем данные отчета
            self.current_report_data = {
                'type': 'security',
                'text': report,
                'security_events': security_events,
                'sensitive_access': sensitive_access,
                'root_activities': root_activities,
                'time_period': 'custom' if self.report_time_type.get() == "custom" else 'all'
            }

        except Exception as e:
            logging.error(f"Ошибка генерации отчета безопасности: {e}")
            messagebox.showerror("Ошибка", f"Не удалось сгенерировать отчет: {e}")

    def save_report(self):
        """сохранение текущего отчета в файл"""
        if not self.current_report_data:
            messagebox.showwarning("Предупреждение", "Нет данных отчета для сохранения")
            return

        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )

        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(self.current_report_data['text'])

                # если есть график, сохраняем его тоже
                if self.current_report_data['type'] == 'statistics':
                    chart_filename = filename.replace('.txt', '_chart.png')
                    try:
                        fig, ax = plt.subplots(figsize=(10, 6))
                        event_types = [x[0] for x in self.current_report_data['chart_data']]
                        counts = [x[1] for x in self.current_report_data['chart_data']]

                        colors = ['#42a5f5', '#66bb6a', '#ffa726', '#ef5350', '#ab47bc', '#26c6da', '#7e57c2']
                        bars = ax.bar(event_types, counts, color=colors[:len(event_types)])
                        ax.set_title("Статистика событий по типам", fontsize=14, fontweight='bold')
                        ax.set_xlabel("Типы событий")
                        ax.set_ylabel("Количество событий")

                        for bar, count in zip(bars, counts):
                            height = bar.get_height()
                            ax.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                                   f'{count}', ha='center', va='bottom')

                        plt.xticks(rotation=45, ha='right')
                        plt.tight_layout()
                        fig.savefig(chart_filename, dpi=300, bbox_inches='tight')
                        plt.close(fig)
                    except Exception as e:
                        logging.error(f"Ошибка сохранения графика: {e}")

                messagebox.showinfo("Успех", f"Отчет сохранен в {filename}")
            except Exception as e:
                messagebox.showerror("Ошибка", f"Не удалось сохранить отчет: {e}")

    def save_settings(self):
        self.config.config.set('Monitoring', 'monitor_files', str(self.monitor_files_var.get()))
        self.config.config.set('Monitoring', 'monitor_processes', str(self.monitor_processes_var.get()))
        self.config.config.set('Monitoring', 'monitor_network', str(self.monitor_network_var.get()))
        self.config.config.set('Monitoring', 'watched_dirs', self.watched_dirs.get(1.0, tk.END).strip())
        self.config.config.set('Database', 'max_size_mb', self.max_db_size.get())

        with open(self.config.config_file, 'w') as f:
            self.config.config.write(f)

        messagebox.showinfo("Успех", "Настройки сохранены! Перезапустите приложение для применения изменений.")

    def export_events(self):
        filename = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")]
        )

        if filename:
            try:
                result = self.auditor.database.execute_query("SELECT * FROM events", fetch=True)

                with open(filename, 'w', encoding='utf-8') as f:
                    # заголовки
                    f.write("ID,Время,ТипСобытия,Пользователь,Процесс,Файл,Сеть,Детали,Важность\n")

                    for row in result:
                        # конвертируем время в московское
                        if row[1]:
                            try:
                                utc_time = datetime.strptime(row[1], '%Y-%m-%d %H:%M:%S')
                                utc_time = pytz.utc.localize(utc_time)
                                moscow_time = utc_time.astimezone(MOSCOW_TZ)
                                time_str = moscow_time.strftime('%Y-%m-%d %H:%M:%S')
                                row_list = list(row)
                                row_list[1] = time_str
                                row = tuple(row_list)
                            except:
                                pass

                        # экранирование запятых в данных
                        escaped_row = [f'"{str(x).replace('"', '""')}"' if ',' in str(x) else str(x) for x in row]
                        f.write(",".join(escaped_row) + "\n")

                messagebox.showinfo("Успех", f"События экспортированы в {filename}")
            except Exception as e:
                logging.error(f"Ошибка экспорта событий: {e}")
                messagebox.showerror("Ошибка", f"Экспорт не удался: {str(e)}")

    def start_monitoring(self):
        monitor_files = self.monitor_files_var.get()
        monitor_processes = self.monitor_processes_var.get()
        monitor_network = self.monitor_network_var.get()

        if monitor_files:
            self.start_file_monitoring()
        if monitor_processes:
            threading.Thread(target=self.monitor_processes_task, daemon=True).start()
        if monitor_network:
            threading.Thread(target=self.monitor_network_task, daemon=True).start()

    def start_file_monitoring(self):
        try:
            watched_dirs = json.loads(self.config.get('Monitoring', 'watched_dirs'))
            event_handler = FileMonitor(self.auditor)
            self.observer = Observer()

            for directory in watched_dirs:
                if os.path.exists(directory):
                    self.observer.schedule(event_handler, directory, recursive=True)
                    logging.info(f"Начато отслеживание директории: {directory}")

            self.observer.start()
            self.auditor.log_event("СИСТЕМА", "audit_tool", "", "", "", "Мониторинг файлов запущен", "ИНФО")
        except Exception as e:
            logging.error(f"Ошибка запуска мониторинга файлов: {e}")
            self.auditor.log_event("СИСТЕМА", "audit_tool", "", "", "", f"Ошибка мониторинга файлов: {str(e)}", "ОШИБКА")

    def monitor_processes_task(self):
        """мониторинг процессов"""
        existing_processes = set(psutil.pids())
        while True:
            try:
                time.sleep(2)
                current_processes = set(psutil.pids())

                # новые процессы
                for pid in current_processes - existing_processes:
                    try:
                        p = psutil.Process(pid)
                        username = p.username()
                        severity = "ПРЕДУПРЕЖДЕНИЕ" if username == "root" else "ИНФО"

                        self.auditor.log_event(
                            event_type="ПРОЦЕСС_ЗАПУЩЕН",
                            user=username,
                            process_name=p.name(),
                            details=f"PID: {pid}, Команда: {' '.join(p.cmdline()[:2])}",
                            severity=severity
                        )
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

                # завершенные процессы
                for pid in existing_processes - current_processes:
                    self.auditor.log_event(
                        event_type="ПРОЦЕСС_ЗАВЕРШЕН",
                        details=f"PID: {pid} завершен",
                        severity="ИНФО"
                    )

                existing_processes = current_processes
            except Exception as e:
                logging.error(f"Ошибка в мониторинге процессов: {e}")
                time.sleep(5)

    def monitor_network_task(self):
        """мониторинг сети"""
        previous_connections = set()
        while True:
            try:
                time.sleep(5)
                current_connections = set()

                for conn in psutil.net_connections(kind='inet'):
                    if conn.status == 'ESTABLISHED' and conn.raddr:
                        conn_id = f"{conn.laddr.ip}:{conn.laddr.port}-{conn.raddr.ip}:{conn.raddr.port}"
                        current_connections.add(conn_id)

                        if conn_id not in previous_connections:
                            try:
                                p = psutil.Process(conn.pid) if conn.pid else None
                                username = p.username() if p else "неизвестно"

                                self.auditor.log_event(
                                    event_type="СЕТЕВОЕ_СОЕДИНЕНИЕ",
                                    user=username,
                                    process_name=p.name() if p else "неизвестно",
                                    network_operation=f"{conn.laddr.ip}:{conn.laddr.port} -> {conn.raddr.ip}:{conn.raddr.port}",
                                    details=f"PID: {conn.pid}, Статус: {conn.status}",
                                    severity="ИНФО"
                                )
                            except (psutil.NoSuchProcess, psutil.AccessDenied):
                                pass

                previous_connections = current_connections
            except Exception as e:
                logging.error(f"Ошибка в мониторинге сети: {e}")
                time.sleep(5)

    def cleanup(self):
        """очистка ресурсов при закрытии приложения"""
        if hasattr(self, 'observer'):
            self.observer.stop()
            self.observer.join()
        if hasattr(self.auditor, 'event_queue'):
            self.auditor.event_queue.stop()

def main():
    # проверка прав
    if os.geteuid() != 0:
        print("Предупреждение: Запуск без прав root. Некоторые функции мониторинга могут быть ограничены.")
        response = input("Продолжить в любом случае? (y/n): ")
        if response.lower() != 'y':
            return

    root = tk.Tk()
    app = AuditGUI(root)

    # загрузка начальных событий
    root.after(1000, app.apply_filters)

    # обработка закрытия окна
    def on_closing():
        app.cleanup()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_closing)

    try:
        root.mainloop()
    except KeyboardInterrupt:
        print("\nЗавершение работы...")
        app.cleanup()
    finally:
        app.cleanup()

if __name__ == "__main__":
    main()
