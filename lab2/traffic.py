#!/usr/bin/env python3
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import threading
import time
import json
import logging
from datetime import datetime
from collections import defaultdict, deque
import subprocess
import os
import socket
import requests
import sys

from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6

# Настройка логирования
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('network_guard.log'),
        logging.StreamHandler()
    ]
)

class AdvancedTrafficAnalyzer:
    def __init__(self):
        self.running = False
        self.sniff_thread = None
        self.analysis_thread = None
        
        # Списки для управления IP
        self.suspicious_ips = set()
        self.blocked_ips = set()
        self.whitelist_ips = set()
        
        # Статистика и данные для анализа
        self.stats = {
            'total_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'icmp_packets': 0,
            'blocked_packets': 0,
            'detected_threats': 0,
            'port_scans': 0,
            'syn_floods': 0,
            'icmp_floods': 0
        }
        
        # Временные данные для анализа
        self.packets_queue = deque(maxlen=1000)
        self.port_scan_data = defaultdict(lambda: deque(maxlen=100))
        self.syn_flood_data = defaultdict(lambda: deque(maxlen=1000))
        self.icmp_flood_data = defaultdict(lambda: deque(maxlen=500))
        self.request_count = defaultdict(int)
        
        # Правила обнаружения (настраиваемые)
        self.rules = {
            'max_packet_size': 1500,
            'port_scan_threshold': 15,
            'syn_flood_threshold': 50,
            'icmp_flood_threshold': 30,
            'repeat_request_threshold': 10,
            'scan_time_frame': 5,
            'enable_size_check': True,
            'enable_port_scan': True,
            'enable_syn_flood': True,
            'enable_icmp_flood': True,
            'enable_repeat_check': True
        }
        
        # Сигнатуры атак
        self.attack_signatures = [
            b'cmd.exe', b'/bin/bash', b'/bin/sh', b'whoami', b'passwd',
            b'SELECT.*FROM', b'UNION.*SELECT', b'DROP.*TABLE',
            b'<script>', b'javascript:', b'eval(', b'alert(',
            b'../', b'/etc/passwd', b'/etc/shadow'
        ]
        
        self.last_event_time = time.time()
        self.load_config()
        self.setup_firewall()

    def load_config(self):
        """Загрузка конфигурации из файла"""
        try:
            if os.path.exists('config.json'):
                with open('config.json', 'r') as f:
                    config = json.load(f)
                    self.blocked_ips = set(config.get('blocked_ips', []))
                    self.whitelist_ips = set(config.get('whitelist_ips', []))
                    self.rules.update(config.get('rules', {}))
        except Exception as e:
            logging.error(f"Error loading config: {e}")

    def save_config(self):
        """Сохранение конфигурации в файл"""
        try:
            config = {
                'blocked_ips': list(self.blocked_ips),
                'whitelist_ips': list(self.whitelist_ips),
                'rules': self.rules
            }
            with open('config.json', 'w') as f:
                json.dump(config, f, indent=2)
        except Exception as e:
            logging.error(f"Error saving config: {e}")

    def setup_firewall(self):
        """Настройка базовых правил firewall"""
        try:
            # Создание цепочки для нашего IDS если её нет
            result = subprocess.run(
                ['sudo', 'iptables', '-L', 'IDS_GUARD'], 
                capture_output=True, text=True
            )
            if result.returncode != 0:
                subprocess.run(['sudo', 'iptables', '-N', 'IDS_GUARD'], check=False)
                subprocess.run(['sudo', 'iptables', '-A', 'INPUT', '-j', 'IDS_GUARD'], check=False)
            
            # Применение существующих блокировок
            for ip in self.blocked_ips:
                self.block_ip_iptables(ip)
                
            logging.info("Firewall setup completed")
        except Exception as e:
            logging.error(f"Error setting up firewall: {e}")

    def block_ip_iptables(self, ip_address):
        """Блокировка IP через iptables"""
        try:
            subprocess.run([
                'sudo', 'iptables', '-A', 'IDS_GUARD', '-s', ip_address, '-j', 'DROP'
            ], check=True)
            return True
        except Exception as e:
            logging.error(f"Error blocking IP {ip_address}: {e}")
            return False

    def unblock_ip_iptables(self, ip_address):
        """Разблокировка IP в iptables"""
        try:
            # Удаляем все правила для этого IP
            while True:
                result = subprocess.run([
                    'sudo', 'iptables', '-D', 'IDS_GUARD', '-s', ip_address, '-j', 'DROP'
                ], capture_output=True)
                if result.returncode != 0:
                    break
            return True
        except Exception as e:
            logging.error(f"Error unblocking IP {ip_address}: {e}")
            return False

    def block_ip(self, ip_address, reason="", auto_block=False):
        """Блокировка IP адреса"""
        if ip_address in self.whitelist_ips:
            logging.info(f"IP {ip_address} is in whitelist, skipping block")
            return False
            
        if ip_address not in self.blocked_ips:
            if self.block_ip_iptables(ip_address):
                self.blocked_ips.add(ip_address)
                self.save_config()
                
                log_msg = f"{'AUTO-BLOCKED' if auto_block else 'BLOCKED'} IP: {ip_address} - Reason: {reason}"
                logging.warning(log_msg)
                
                # Добавляем в подозрительные если это автоматическая блокировка
                if auto_block:
                    self.suspicious_ips.add(ip_address)
                
                return True
        return False

    def unblock_ip(self, ip_address):
        """Разблокировка IP адреса"""
        if ip_address in self.blocked_ips:
            if self.unblock_ip_iptables(ip_address):
                self.blocked_ips.remove(ip_address)
                self.save_config()
                logging.info(f"UNBLOCKED IP: {ip_address}")
                return True
        return False

    def add_to_whitelist(self, ip_address):
        """Добавление IP в белый список"""
        self.whitelist_ips.add(ip_address)
        self.save_config()
        # Если IP был заблокирован, разблокируем его
        if ip_address in self.blocked_ips:
            self.unblock_ip(ip_address)
        logging.info(f"Added {ip_address} to whitelist")

    def remove_from_whitelist(self, ip_address):
        """Удаление IP из белого списка"""
        if ip_address in self.whitelist_ips:
            self.whitelist_ips.remove(ip_address)
            self.save_config()
            logging.info(f"Removed {ip_address} from whitelist")

    def get_isp_info(self, ip):
        """Получение информации об ISP для IP"""
        try:
            response = requests.get(f"https://api.iplocation.net/?ip={ip}", timeout=5)
            data = response.json()
            if data.get("response_code") == "200":
                isp = data.get("isp", "Unknown ISP")
                country = data.get("country_name", "Unknown Country")
                return f"{isp} ({country})"
            else:
                return "Unknown ISP"
        except Exception as e:
            logging.debug(f"Error fetching ISP info for {ip}: {e}")
            return "Unknown ISP"

    def detect_threats(self, packet):
        """Основной метод обнаружения угроз"""
        current_time = time.time()
        
        # Базовые проверки
        if not packet.haslayer(IP):
            return
        
        src_ip = packet[IP].src
        
        # Пропускаем whitelist IP
        if src_ip in self.whitelist_ips:
            return
        
        # Проверка на заблокированные IP
        if src_ip in self.blocked_ips:
            self.stats['blocked_packets'] += 1
            return

        # Обновление общей статистики
        self.stats['total_packets'] += 1
        if packet.haslayer(TCP):
            self.stats['tcp_packets'] += 1
        elif packet.haslayer(UDP):
            self.stats['udp_packets'] += 1
        elif packet.haslayer(ICMP):
            self.stats['icmp_packets'] += 1

        # Применение методов обнаружения
        threats_detected = []
        
        if self.rules['enable_size_check']:
            if self.detect_oversized_packet(packet):
                threats_detected.append(("Oversized packet", src_ip))
        
        if self.rules['enable_port_scan']:
            if self.detect_port_scan(packet, current_time):
                threats_detected.append(("Port scan", src_ip))
                self.stats['port_scans'] += 1
        
        if self.rules['enable_syn_flood'] and packet.haslayer(TCP):
            if self.detect_syn_flood(packet, current_time):
                threats_detected.append(("SYN flood", src_ip))
                self.stats['syn_floods'] += 1
        
        if self.rules['enable_icmp_flood'] and packet.haslayer(ICMP):
            if self.detect_icmp_flood(packet, current_time):
                threats_detected.append(("ICMP flood", src_ip))
                self.stats['icmp_floods'] += 1
        
        if self.rules['enable_repeat_check']:
            if self.detect_repeat_requests(packet, current_time):
                threats_detected.append(("Repeat requests", src_ip))
        
        if self.detect_suspicious_payload(packet):
            threats_detected.append(("Suspicious payload", src_ip))

        # Обработка обнаруженных угроз
        for threat_type, ip in threats_detected:
            self.stats['detected_threats'] += 1
            self.suspicious_ips.add(ip)
            
            # Автоматическая блокировка для определенных типов угроз
            if threat_type in ["SYN flood", "ICMP flood"]:
                self.block_ip(ip, f"Auto-block: {threat_type}", auto_block=True)

    def detect_oversized_packet(self, packet):
        """Обнаружение аномально больших пакетов"""
        packet_size = len(packet)
        if packet_size > self.rules['max_packet_size']:
            logging.warning(f"Oversized packet from {packet[IP].src}: {packet_size} bytes")
            return True
        return False

    def detect_port_scan(self, packet, current_time):
        """Обнаружение сканирования портов"""
        if packet.haslayer(TCP):
            src_ip = packet[IP].src
            dst_port = packet[TCP].dport
            
            self.port_scan_data[src_ip].append((current_time, dst_port))
            
            # Анализ последних записей
            time_window = self.rules['scan_time_frame']
            recent_attempts = [
                attempt for attempt in self.port_scan_data[src_ip]
                if current_time - attempt[0] <= time_window
            ]
            
            unique_ports = len(set(attempt[1] for attempt in recent_attempts))
            
            if unique_ports > self.rules['port_scan_threshold']:
                logging.warning(f"Port scan detected from {src_ip}: {unique_ports} unique ports in {time_window}s")
                return True
        return False

    def detect_syn_flood(self, packet, current_time):
        """Обнаружение SYN flood атаки"""
        if packet[TCP].flags == 'S':  # SYN packet
            src_ip = packet[IP].src
            
            self.syn_flood_data[src_ip].append(current_time)
            
            # Анализ SYN пакетов за последнюю секунду
            recent_syns = [
                t for t in self.syn_flood_data[src_ip]
                if current_time - t <= 1
            ]
            
            if len(recent_syns) > self.rules['syn_flood_threshold']:
                logging.warning(f"SYN flood detected from {src_ip}: {len(recent_syns)} SYN packets in 1s")
                return True
        return False

    def detect_icmp_flood(self, packet, current_time):
        """Обнаружение ICMP flood атаки"""
        src_ip = packet[IP].src
        
        self.icmp_flood_data[src_ip].append(current_time)
        
        # Анализ ICMP пакетов за последнюю секунду
        recent_icmp = [
            t for t in self.icmp_flood_data[src_ip]
            if current_time - t <= 1
        ]
        
        if len(recent_icmp) > self.rules['icmp_flood_threshold']:
            logging.warning(f"ICMP flood detected from {src_ip}: {len(recent_icmp)} ICMP packets in 1s")
            return True
        return False

    def detect_repeat_requests(self, packet, current_time):
        """Обнаружение повторяющихся запросов"""
        src_ip = packet[IP].src
        
        self.request_count[src_ip] += 1
        
        if (self.request_count[src_ip] > self.rules['repeat_request_threshold'] and 
            (current_time - self.last_event_time) < self.rules['scan_time_frame']):
            logging.warning(f"Repeat requests from {src_ip}: {self.request_count[src_ip]} requests")
            self.last_event_time = current_time
            return True
        return False

    def detect_suspicious_payload(self, packet):
        """Обнаружение подозрительного содержимого в пакетах"""
        if packet.haslayer(Raw):
            payload = bytes(packet[Raw])
            
            for signature in self.attack_signatures:
                if signature in payload.lower():
                    src_ip = packet[IP].src
                    logging.warning(f"Suspicious payload from {src_ip}: {signature}")
                    return True
        return False

    def packet_handler(self, packet):
        """Обработчик пакетов для Scapy"""
        if self.running:
            self.packets_queue.append(packet)
            self.detect_threats(packet)

    def start_monitoring(self, interface=None):
        """Запуск мониторинга сети"""
        if not self.running:
            self.running = True
            self.sniff_thread = threading.Thread(
                target=self._sniff_worker,
                args=(interface,),
                daemon=True
            )
            self.sniff_thread.start()
            
            # Запуск фонового анализа
            self.analysis_thread = threading.Thread(
                target=self._analysis_worker,
                daemon=True
            )
            self.analysis_thread.start()
            
            logging.info("Network monitoring started")

    def _sniff_worker(self, interface):
        """Рабочий поток для захвата пакетов"""
        try:
            sniff(
                prn=self.packet_handler,
                store=0,
                iface=interface,
                filter="ip or ip6"
            )
        except Exception as e:
            logging.error(f"Sniffing error: {e}")

    def _analysis_worker(self):
        """Фоновый анализ собранных данных"""
        while self.running:
            time.sleep(1)
            # Здесь можно добавить дополнительный анализ

    def stop_monitoring(self):
        """Остановка мониторинга"""
        self.running = False
        if self.sniff_thread:
            self.sniff_thread.join(timeout=5)
        logging.info("Network monitoring stopped")

    def quick_scan(self, duration=5):
        """Быстрое сканирование на указанное время"""
        def quick_sniff():
            sniff(timeout=duration, prn=self.packet_handler, store=False)
        
        scan_thread = threading.Thread(target=quick_sniff, daemon=True)
        scan_thread.start()
        return scan_thread

    def get_suspicious_ips_with_info(self):
        """Получение подозрительных IP с информацией об ISP"""
        result = []
        for ip in self.suspicious_ips:
            if ip not in self.blocked_ips:  # Не показываем уже заблокированные
                isp_info = self.get_isp_info(ip)
                result.append((ip, isp_info))
        return result

    def get_stats(self):
        """Получение текущей статистики"""
        return self.stats.copy()

    def update_rules(self, new_rules):
        """Обновление правил обнаружения"""
        self.rules.update(new_rules)
        self.save_config()

class ModernNetworkGuardGUI:
    def __init__(self):
        self.analyzer = AdvancedTrafficAnalyzer()
        self.setup_gui()
        self.update_display()

    def setup_gui(self):
        """Настройка современного графического интерфейса"""
        self.root = tk.Tk()
        self.root.title("Network Guard - Advanced Traffic Analyzer")
        self.root.geometry("1000x700")
        
        # Стиль
        style = ttk.Style()
        style.configure("TNotebook.Tab", font=('Helvetica', 10))
        style.configure("Title.TLabel", font=('Helvetica', 14, 'bold'))
        
        # Создание вкладок
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Вкладки
        self.dashboard_frame = ttk.Frame(notebook)
        self.scan_frame = ttk.Frame(notebook)
        self.threats_frame = ttk.Frame(notebook)
        self.firewall_frame = ttk.Frame(notebook)
        self.settings_frame = ttk.Frame(notebook)
        
        notebook.add(self.dashboard_frame, text='Dashboard')
        notebook.add(self.scan_frame, text='Quick Scan')
        notebook.add(self.threats_frame, text='Threat Detection')
        notebook.add(self.firewall_frame, text='Firewall')
        notebook.add(self.settings_frame, text='Settings')
        
        self.setup_dashboard()
        self.setup_scan_tab()
        self.setup_threats_tab()
        self.setup_firewall_tab()
        self.setup_settings_tab()

    def setup_dashboard(self):
        """Настройка вкладки Dashboard"""
        # Заголовок
        title_label = ttk.Label(self.dashboard_frame, text="Network Security Dashboard", style="Title.TLabel")
        title_label.pack(pady=10)
        
        # Статистика
        stats_frame = ttk.LabelFrame(self.dashboard_frame, text="Real-time Statistics")
        stats_frame.pack(fill='x', padx=10, pady=5)
        
        self.stats_labels = {}
        stats_grid = ttk.Frame(stats_frame)
        stats_grid.pack(fill='x', padx=10, pady=10)
        
        stats_config = [
            ("Total Packets", "total_packets", 0),
            ("TCP Packets", "tcp_packets", 1),
            ("UDP Packets", "udp_packets", 2),
            ("ICMP Packets", "icmp_packets", 0),
            ("Blocked Packets", "blocked_packets", 1),
            ("Detected Threats", "detected_threats", 2),
            ("Port Scans", "port_scans", 0),
            ("SYN Floods", "syn_floods", 1),
            ("ICMP Floods", "icmp_floods", 2)
        ]
        
        for i, (text, key, col) in enumerate(stats_config):
            row = i // 3
            frame = ttk.Frame(stats_grid)
            frame.grid(row=row, column=col, sticky='w', padx=5, pady=2)
            
            ttk.Label(frame, text=f"{text}:").pack(side='left')
            self.stats_labels[key] = ttk.Label(frame, text="0", font=('Helvetica', 10, 'bold'))
            self.stats_labels[key].pack(side='left', padx=(5, 0))
        
        # Управление мониторингом
        control_frame = ttk.LabelFrame(self.dashboard_frame, text="Monitoring Control")
        control_frame.pack(fill='x', padx=10, pady=5)
        
        control_subframe = ttk.Frame(control_frame)
        control_subframe.pack(padx=10, pady=10)
        
        self.start_btn = ttk.Button(control_subframe, text="Start Continuous Monitoring", 
                                   command=self.start_continuous_monitoring)
        self.start_btn.pack(side='left', padx=5)
        
        self.stop_btn = ttk.Button(control_subframe, text="Stop Monitoring", 
                                  command=self.stop_monitoring, state='disabled')
        self.stop_btn.pack(side='left', padx=5)
        
        # Интерфейс для мониторинга
        interface_frame = ttk.Frame(control_subframe)
        interface_frame.pack(side='left', padx=20)
        
        ttk.Label(interface_frame, text="Interface:").pack(side='left')
        self.interface_var = tk.StringVar(value="eth0")
        interface_combo = ttk.Combobox(interface_frame, textvariable=self.interface_var, 
                                      values=["eth0", "wlan0", "any"], width=10)
        interface_combo.pack(side='left', padx=5)
        
        # Логи
        log_frame = ttk.LabelFrame(self.dashboard_frame, text="Security Log")
        log_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        self.log_text = scrolledtext.ScrolledText(log_frame, height=15, width=100)
        self.log_text.pack(fill='both', expand=True, padx=10, pady=10)
        self.log_text.config(state='disabled')

    def setup_scan_tab(self):
        """Настройка вкладки быстрого сканирования"""
        ttk.Label(self.scan_frame, text="Quick Network Scan", style="Title.TLabel").pack(pady=10)
        
        scan_config = ttk.LabelFrame(self.scan_frame, text="Scan Configuration")
        scan_config.pack(fill='x', padx=10, pady=5)
        
        # Длительность сканирования
        duration_frame = ttk.Frame(scan_config)
        duration_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(duration_frame, text="Scan Duration (seconds):").pack(side='left')
        self.scan_duration = tk.IntVar(value=5)
        ttk.Spinbox(duration_frame, from_=1, to=60, textvariable=self.scan_duration, width=5).pack(side='left', padx=5)
        
        # Кнопка сканирования
        ttk.Button(scan_config, text="Start Quick Scan", command=self.start_quick_scan).pack(pady=10)
        
        # Результаты сканирования
        results_frame = ttk.LabelFrame(self.scan_frame, text="Scan Results")
        results_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        self.scan_results = scrolledtext.ScrolledText(results_frame, height=15)
        self.scan_results.pack(fill='both', expand=True, padx=10, pady=10)
        self.scan_results.config(state='disabled')

    def setup_threats_tab(self):
        """Настройка вкладки обнаружения угроз"""
        ttk.Label(self.threats_frame, text="Threat Detection", style="Title.TLabel").pack(pady=10)
        
        # Список подозрительных IP
        threats_frame = ttk.LabelFrame(self.threats_frame, text="Suspicious IP Addresses")
        threats_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        # Заголовок таблицы
        header_frame = ttk.Frame(threats_frame)
        header_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(header_frame, text="Select", width=8).pack(side='left')
        ttk.Label(header_frame, text="IP Address", width=15).pack(side='left')
        ttk.Label(header_frame, text="ISP Information", width=40).pack(side='left')
        ttk.Label(header_frame, text="Action", width=15).pack(side='left')
        
        # Фрейм для списка IP (с прокруткой)
        list_frame = ttk.Frame(threats_frame)
        list_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        self.threats_canvas = tk.Canvas(list_frame, height=300)
        scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=self.threats_canvas.yview)
        self.scrollable_frame = ttk.Frame(self.threats_canvas)
        
        self.scrollable_frame.bind(
            "<Configure>",
            lambda e: self.threats_canvas.configure(scrollregion=self.threats_canvas.bbox("all"))
        )
        
        self.threats_canvas.create_window((0, 0), window=self.scrollable_frame, anchor="nw")
        self.threats_canvas.configure(yscrollcommand=scrollbar.set)
        
        self.threats_canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        self.ip_checkboxes = {}
        
        # Кнопки управления
        button_frame = ttk.Frame(threats_frame)
        button_frame.pack(fill='x', padx=10, pady=10)
        
        ttk.Button(button_frame, text="Block Selected", command=self.block_selected_ips).pack(side='left', padx=5)
        ttk.Button(button_frame, text="Add to Whitelist", command=self.whitelist_selected_ips).pack(side='left', padx=5)
        ttk.Button(button_frame, text="Refresh List", command=self.update_threats_list).pack(side='left', padx=5)
        ttk.Button(button_frame, text="Clear List", command=self.clear_threats_list).pack(side='left', padx=5)

    def setup_firewall_tab(self):
        """Настройка вкладки управления фаерволом"""
        ttk.Label(self.firewall_frame, text="Firewall Management", style="Title.TLabel").pack(pady=10)
        
        # Блокировка IP вручную
        manual_block_frame = ttk.LabelFrame(self.firewall_frame, text="Manual IP Management")
        manual_block_frame.pack(fill='x', padx=10, pady=5)
        
        input_frame = ttk.Frame(manual_block_frame)
        input_frame.pack(fill='x', padx=10, pady=10)
        
        ttk.Label(input_frame, text="IP Address:").pack(side='left')
        self.manual_ip = tk.StringVar()
        ttk.Entry(input_frame, textvariable=self.manual_ip, width=15).pack(side='left', padx=5)
        
        ttk.Label(input_frame, text="Reason:").pack(side='left', padx=(20, 0))
        self.manual_reason = tk.StringVar()
        ttk.Entry(input_frame, textvariable=self.manual_reason, width=30).pack(side='left', padx=5)
        
        action_frame = ttk.Frame(manual_block_frame)
        action_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(action_frame, text="Block IP", command=self.manual_block_ip).pack(side='left', padx=5)
        ttk.Button(action_frame, text="Unblock IP", command=self.manual_unblock_ip).pack(side='left', padx=5)
        ttk.Button(action_frame, text="Add to Whitelist", command=self.manual_whitelist_ip).pack(side='left', padx=5)
        
        # Списки IP
        lists_frame = ttk.Frame(self.firewall_frame)
        lists_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        # Заблокированные IP
        blocked_frame = ttk.LabelFrame(lists_frame, text="Blocked IPs")
        blocked_frame.pack(side='left', fill='both', expand=True, padx=5)
        
        self.blocked_listbox = tk.Listbox(blocked_frame, height=10)
        self.blocked_listbox.pack(fill='both', expand=True, padx=10, pady=10)
        
        ttk.Button(blocked_frame, text="Unblock Selected", command=self.unblock_selected).pack(pady=5)
        
        # Белый список
        whitelist_frame = ttk.LabelFrame(lists_frame, text="Whitelist IPs")
        whitelist_frame.pack(side='right', fill='both', expand=True, padx=5)
        
        self.whitelist_listbox = tk.Listbox(whitelist_frame, height=10)
        self.whitelist_listbox.pack(fill='both', expand=True, padx=10, pady=10)
        
        ttk.Button(whitelist_frame, text="Remove Selected", command=self.remove_from_whitelist).pack(pady=5)

    def setup_settings_tab(self):
        """Настройка вкладки параметров"""
        ttk.Label(self.settings_frame, text="Detection Settings", style="Title.TLabel").pack(pady=10)
        
        settings_frame = ttk.LabelFrame(self.settings_frame, text="Threat Detection Rules")
        settings_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        # Чекбоксы для включения/выключения обнаружения
        detection_frame = ttk.Frame(settings_frame)
        detection_frame.pack(fill='x', padx=10, pady=10)
        
        self.enable_vars = {}
        detection_types = [
            ("Enable oversized packet detection", "enable_size_check"),
            ("Enable port scan detection", "enable_port_scan"),
            ("Enable SYN flood detection", "enable_syn_flood"),
            ("Enable ICMP flood detection", "enable_icmp_flood"),
            ("Enable repeat request detection", "enable_repeat_check")
        ]
        
        for text, key in detection_types:
            var = tk.BooleanVar(value=self.analyzer.rules[key])
            self.enable_vars[key] = var
            ttk.Checkbutton(detection_frame, text=text, variable=var).pack(anchor='w')
        
        # Параметры
        params_frame = ttk.Frame(settings_frame)
        params_frame.pack(fill='x', padx=10, pady=10)
        
        self.param_vars = {}
        params_config = [
            ("Max packet size (bytes):", "max_packet_size", 1500),
            ("Port scan threshold:", "port_scan_threshold", 15),
            ("SYN flood threshold:", "syn_flood_threshold", 50),
            ("ICMP flood threshold:", "icmp_flood_threshold", 30),
            ("Repeat request threshold:", "repeat_request_threshold", 10),
            ("Scan time frame (seconds):", "scan_time_frame", 5)
        ]
        
        for i, (text, key, default) in enumerate(params_config):
            frame = ttk.Frame(params_frame)
            frame.grid(row=i//2, column=i%2, sticky='w', padx=10, pady=5)
            
            ttk.Label(frame, text=text).pack(side='left')
            var = tk.IntVar(value=self.analyzer.rules[key])
            self.param_vars[key] = var
            ttk.Spinbox(frame, from_=1, to=10000, textvariable=var, width=8).pack(side='left', padx=5)
        
        # Кнопка применения настроек
        ttk.Button(settings_frame, text="Apply Settings", command=self.apply_settings).pack(pady=10)

    # Методы управления
    def start_continuous_monitoring(self):
        """Запуск непрерывного мониторинга"""
        interface = self.interface_var.get()
        if interface == "any":
            interface = None
            
        self.analyzer.start_monitoring(interface)
        self.start_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self.log_message("Continuous monitoring started")

    def stop_monitoring(self):
        """Остановка мониторинга"""
        self.analyzer.stop_monitoring()
        self.start_btn.config(state='normal')
        self.stop_btn.config(state='disabled')
        self.log_message("Monitoring stopped")

    def start_quick_scan(self):
        """Запуск быстрого сканирования"""
        duration = self.scan_duration.get()
        self.log_message(f"Starting quick scan for {duration} seconds...")
        
        # Очистка предыдущих результатов
        self.analyzer.suspicious_ips.clear()
        
        scan_thread = self.analyzer.quick_scan(duration)
        
        # Проверка завершения сканирования
        self.root.after(100, lambda: self.check_scan_complete(scan_thread, duration))

    def check_scan_complete(self, scan_thread, duration):
        """Проверка завершения сканирования"""
        if scan_thread.is_alive():
            self.root.after(100, lambda: self.check_scan_complete(scan_thread, duration))
        else:
            self.log_message(f"Quick scan completed. Duration: {duration} seconds")
            self.update_scan_results()
            self.update_threats_list()

    def update_scan_results(self):
        """Обновление результатов сканирования"""
        self.scan_results.config(state='normal')
        self.scan_results.delete(1.0, tk.END)
        
        stats = self.analyzer.get_stats()
        self.scan_results.insert(tk.END, "=== SCAN RESULTS ===\n\n")
        
        for key, value in stats.items():
            self.scan_results.insert(tk.END, f"{key.replace('_', ' ').title()}: {value}\n")
        
        suspicious_ips = self.analyzer.get_suspicious_ips_with_info()
        if suspicious_ips:
            self.scan_results.insert(tk.END, f"\nSuspicious IPs found: {len(suspicious_ips)}\n")
            for ip, isp_info in suspicious_ips:
                self.scan_results.insert(tk.END, f"  {ip} - {isp_info}\n")
        else:
            self.scan_results.insert(tk.END, "\nNo suspicious IPs detected.\n")
        
        self.scan_results.config(state='disabled')

    def update_threats_list(self):
        """Обновление списка угроз"""
        # Очистка текущего списка
        for widget in self.scrollable_frame.winfo_children():
            widget.destroy()
        
        self.ip_checkboxes.clear()
        
        # Добавление новых записей
        suspicious_ips = self.analyzer.get_suspicious_ips_with_info()
        
        for i, (ip, isp_info) in enumerate(suspicious_ips):
            row_frame = ttk.Frame(self.scrollable_frame)
            row_frame.pack(fill='x', pady=2)
            
            var = tk.BooleanVar()
            cb = ttk.Checkbutton(row_frame, variable=var)
            cb.pack(side='left', padx=5)
            self.ip_checkboxes[ip] = var
            
            ttk.Label(row_frame, text=ip, width=15).pack(side='left')
            ttk.Label(row_frame, text=isp_info, width=40).pack(side='left')
            
            action_frame = ttk.Frame(row_frame)
            action_frame.pack(side='right')
            
            ttk.Button(action_frame, text="Block", 
                      command=lambda ip=ip: self.block_single_ip(ip)).pack(side='left', padx=2)
            ttk.Button(action_frame, text="Whitelist", 
                      command=lambda ip=ip: self.whitelist_single_ip(ip)).pack(side='left', padx=2)

    def block_selected_ips(self):
        """Блокировка выбранных IP"""
        selected_ips = [ip for ip, var in self.ip_checkboxes.items() if var.get()]
        if not selected_ips:
            messagebox.showwarning("Warning", "No IPs selected for blocking")
            return
        
        for ip in selected_ips:
            self.analyzer.block_ip(ip, "Manual block from GUI")
        
        self.log_message(f"Blocked {len(selected_ips)} IP addresses")
        self.update_threats_list()
        self.update_blocked_list()

    def whitelist_selected_ips(self):
        """Добавление выбранных IP в белый список"""
        selected_ips = [ip for ip, var in self.ip_checkboxes.items() if var.get()]
        if not selected_ips:
            messagebox.showwarning("Warning", "No IPs selected for whitelist")
            return
        
        for ip in selected_ips:
            self.analyzer.add_to_whitelist(ip)
        
        self.log_message(f"Added {len(selected_ips)} IPs to whitelist")
        self.update_threats_list()
        self.update_whitelist()

    def block_single_ip(self, ip):
        """Блокировка одного IP"""
        self.analyzer.block_ip(ip, "Manual block from GUI")
        self.log_message(f"Blocked IP: {ip}")
        self.update_threats_list()
        self.update_blocked_list()

    def whitelist_single_ip(self, ip):
        """Добавление одного IP в белый список"""
        self.analyzer.add_to_whitelist(ip)
        self.log_message(f"Added to whitelist: {ip}")
        self.update_threats_list()
        self.update_whitelist()

    def clear_threats_list(self):
        """Очистка списка угроз"""
        self.analyzer.suspicious_ips.clear()
        self.update_threats_list()
        self.log_message("Threats list cleared")

    def manual_block_ip(self):
        """Ручная блокировка IP"""
        ip = self.manual_ip.get().strip()
        reason = self.manual_reason.get().strip() or "Manual block"
        
        if ip:
            if self.analyzer.block_ip(ip, reason):
                self.log_message(f"Manually blocked IP: {ip} - Reason: {reason}")
                self.manual_ip.set("")
                self.manual_reason.set("")
                self.update_blocked_list()
            else:
                messagebox.showerror("Error", f"Failed to block IP: {ip}")

    def manual_unblock_ip(self):
        """Ручная разблокировка IP"""
        ip = self.manual_ip.get().strip()
        if ip:
            if self.analyzer.unblock_ip(ip):
                self.log_message(f"Unblocked IP: {ip}")
                self.manual_ip.set("")
                self.update_blocked_list()
            else:
                messagebox.showerror("Error", f"IP {ip} is not blocked or error occurred")

    def manual_whitelist_ip(self):
        """Ручное добавление IP в белый список"""
        ip = self.manual_ip.get().strip()
        if ip:
            self.analyzer.add_to_whitelist(ip)
            self.log_message(f"Added to whitelist: {ip}")
            self.manual_ip.set("")
            self.update_whitelist()

    def unblock_selected(self):
        """Разблокировка выбранного IP"""
        selection = self.blocked_listbox.curselection()
        if selection:
            ip = self.blocked_listbox.get(selection[0])
            self.analyzer.unblock_ip(ip)
            self.update_blocked_list()
            self.log_message(f"Unblocked IP: {ip}")

    def remove_from_whitelist(self):
        """Удаление выбранного IP из белого списка"""
        selection = self.whitelist_listbox.curselection()
        if selection:
            ip = self.whitelist_listbox.get(selection[0])
            self.analyzer.remove_from_whitelist(ip)
            self.update_whitelist()
            self.log_message(f"Removed from whitelist: {ip}")

    def apply_settings(self):
        """Применение настроек"""
        new_rules = {}
        
        # Чекбоксы
        for key, var in self.enable_vars.items():
            new_rules[key] = var.get()
        
        # Параметры
        for key, var in self.param_vars.items():
            new_rules[key] = var.get()
        
        self.analyzer.update_rules(new_rules)
        self.log_message("Settings applied successfully")
        messagebox.showinfo("Success", "Settings applied successfully")

    def update_display(self):
        """Обновление всего интерфейса"""
        # Статистика
        stats = self.analyzer.get_stats()
        for key, label in self.stats_labels.items():
            if key in stats:
                label.config(text=str(stats[key]))
        
        # Списки
        self.update_threats_list()
        self.update_blocked_list()
        self.update_whitelist()
        
        # Следующее обновление
        self.root.after(1000, self.update_display)

    def update_blocked_list(self):
        """Обновление списка заблокированных IP"""
        self.blocked_listbox.delete(0, tk.END)
        for ip in self.analyzer.blocked_ips:
            self.blocked_listbox.insert(tk.END, ip)

    def update_whitelist(self):
        """Обновление белого списка"""
        self.whitelist_listbox.delete(0, tk.END)
        for ip in self.analyzer.whitelist_ips:
            self.whitelist_listbox.insert(tk.END, ip)

    def log_message(self, message):
        """Добавление сообщения в лог"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_text.config(state='normal')
        self.log_text.insert(tk.END, f"[{timestamp}] {message}\n")
        self.log_text.see(tk.END)
        self.log_text.config(state='disabled')

    def run(self):
        """Запуск приложения"""
        # Проверка прав
        if os.geteuid() != 0:
            messagebox.showerror("Error", "This application requires root privileges. Please run with sudo.")
            return
        
        try:
            self.root.mainloop()
        finally:
            self.analyzer.stop_monitoring()

def main():
    app = ModernNetworkGuardGUI()
    app.run()

if __name__ == "__main__":
    main()
