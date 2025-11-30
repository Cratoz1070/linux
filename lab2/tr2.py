#!/usr/bin/env python3
import tkinter as tk # для графического интерфейса
from tkinter import ttk, messagebox, scrolledtext
import threading
import time
from collections import defaultdict, deque # структуры для хранения
import subprocess
import os
from scapy.all import * # для работы с сетевыми пакетами

def load_settings():
    settings_file = "/home/yan/lab2/settings.txt"
    settings = {}

    with open(settings_file, 'r') as f:
        for line in f:
            line = line.strip()
            if line and '=' in line:
                key, value = line.split('=', 1)
                settings[key.strip()] = value.strip()

    settings['max_packet_size'] = int(settings['max_packet_size'])
    settings['port_scan_threshold'] = int(settings['port_scan_threshold'])
    settings['syn_flood_threshold'] = int(settings['syn_flood_threshold'])
    settings['scan_duration'] = int(settings['scan_duration'])
    return settings


SETTINGS = load_settings() # загружаем настройки

class SimpleTrafficGuard: # класс сетевого мониторинга и защиты
    def __init__(self): # конструктор класса
        self.running = False
        self.suspicious_ips = {}  # словарь: ip -> список причин
        self.blocked_ips = set() # множество заблокированных айпи
        self.all_ips = {}  # словарь для хранения всех IP-адресов и их статуса
        self.stats = {'total_packets': 0, 'blocked_packets': 0, 'threats': 0}
        self.port_scan_data = defaultdict(lambda: deque(maxlen=50)) # история сканирования портов

    def block_ip(self, ip): # блокировка айпи
        try:
            subprocess.run(['sudo', 'iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP'], check=True)
            icmp_packet = IP(dst=ip)/ICMP(type=3, code=1) # создание ICMP пакета
            send(icmp_packet, verbose=0)
            self.blocked_ips.add(ip)
            # Обновляем статус IP в all_ips
            if ip in self.all_ips:
                self.all_ips[ip]['status'] = 'blocked'
            print(f"Отправлен ICMP Host Unreachable для {ip}") # логирование
            return True
        except Exception as e:
            print(f"Ошибка ICMP блокировки: {e}")
            return False

    def unblock_ip(self, ip): # разблокировка айпи
        try:
            subprocess.run(['sudo', 'iptables', '-D', 'INPUT', '-s', ip, '-j', 'DROP'], check=True)
            self.blocked_ips.discard(ip)
            # Обновляем статус IP в all_ips
            if ip in self.all_ips:
                if ip in self.suspicious_ips:
                    self.all_ips[ip]['status'] = 'suspicious'
                else:
                    self.all_ips[ip]['status'] = 'normal'
            print(f"Разблокирован IP: {ip}")
            return True
        except Exception as e:
            print(f"Ошибка разблокировки IP {ip}: {e}")
            return False

    def add_suspicious_reason(self, ip, reason): # добавление причины подозрительности
        if ip not in self.suspicious_ips:
            self.suspicious_ips[ip] = []
        if reason not in self.suspicious_ips[ip]:  # избегаем дублирования причин
            self.suspicious_ips[ip].append(reason)

        # Обновляем статус в all_ips
        if ip not in self.all_ips:
            self.all_ips[ip] = {'status': 'suspicious', 'first_seen': time.time(), 'last_seen': time.time(), 'packet_count': 0}
        else:
            self.all_ips[ip]['status'] = 'suspicious'

    def update_ip_info(self, ip): # обновление информации об IP
        current_time = time.time()
        if ip not in self.all_ips:
            self.all_ips[ip] = {
                'status': 'normal',
                'first_seen': current_time,
                'last_seen': current_time,
                'packet_count': 1
            }
        else:
            self.all_ips[ip]['last_seen'] = current_time
            self.all_ips[ip]['packet_count'] += 1

        # Если IP заблокирован, обновляем статус
        if ip in self.blocked_ips:
            self.all_ips[ip]['status'] = 'blocked'
        # Если IP подозрительный, обновляем статус
        elif ip in self.suspicious_ips:
            self.all_ips[ip]['status'] = 'suspicious'

    def detect_threats(self, packet): # обнаружение угроз
        if not packet.haslayer(IP):
            return
        src_ip = packet[IP].src # получение айпи отправителя

        # Обновляем информацию об IP
        self.update_ip_info(src_ip)

        if src_ip in self.blocked_ips: # если уже заблокировано - пропускаем
            self.stats['blocked_packets'] += 1
            return

        self.stats['total_packets'] += 1

        if packet.haslayer(TCP): # проверяем на сканирование
            dst_port = packet[TCP].dport # получение порта который атакуют
            self.port_scan_data[src_ip].append((time.time(), dst_port))
            recent = [p for p in self.port_scan_data[src_ip] if time.time() - p[0] <= 5]
            unique_ports = len(set(p[1] for p in recent)) #считаем уникальные порты за 5 секунд
            if unique_ports > SETTINGS['port_scan_threshold']: # если больше порога
                reason = f"Сканирование портов ({unique_ports} портов за 5 сек)"
                self.add_suspicious_reason(src_ip, reason)
                self.stats['threats'] += 1
                return f"Сканирование портов: {src_ip} ({unique_ports} портов)"

        if packet.haslayer(TCP) and packet[TCP].flags == 'S': # проверяем на SYN-флуд
            syn_count = sum(1 for p in self.port_scan_data[src_ip]
                          if time.time() - p[0] <= 1)
            if syn_count > SETTINGS['syn_flood_threshold']:
                reason = f"SYN flood ({syn_count} SYN-пакетов за 1 сек)"
                self.add_suspicious_reason(src_ip, reason)
                self.stats['threats'] += 1
                return f"SYN flood: {src_ip}"

        if len(packet) > SETTINGS['max_packet_size']: # проверяем на большие пакеты
            reason = f"Большой пакет ({len(packet)} байт)"
            self.add_suspicious_reason(src_ip, reason)
            self.stats['threats'] += 1
            return f"Большой пакет: {src_ip}"

    def packet_handler(self, packet): # обработчик пакетов
        if self.running:
            threat = self.detect_threats(packet)
            if threat:
                print(f"УГРОЗА: {threat}")

    def start_monitoring(self): # запуск мониторинга
        if not self.running:
            self.running = True
            thread = threading.Thread(target=self._sniff_worker, daemon=True)
            thread.start()

    def _sniff_worker(self): # захват пакетов
        try:
            sniff(prn=self.packet_handler, store=0, iface=SETTINGS['interface'])
        except Exception as e:
            print(f"Ошибка захвата пакетов: {e}")

    def stop_monitoring(self): # остановка мониторинга
        self.running = False

    def quick_scan(self, duration=5): # быстрое сканирование
        def scan():
            sniff(timeout=duration, prn=self.packet_handler, store=False)
        self.suspicious_ips.clear()
        thread = threading.Thread(target=scan, daemon=True)
        thread.start()
        return thread

class SimpleGuardGUI: # класс графического интерфейса
    def __init__(self): # инициализация
        self.guard = SimpleTrafficGuard()
        self.setup_gui()
        self.update_display()

    def setup_gui(self): # окно
        self.root = tk.Tk()
        self.root.title("Сетевой Защитник")
        self.root.geometry("900x700")  # увеличил размер для новой вкладки

        main_frame = ttk.Frame(self.root, padding="10") # фрейм
        main_frame.pack(fill='both', expand=True)

        # Информация о настройках
        settings_info = f"Интерфейс: {SETTINGS['interface']} | Порог сканирования: {SETTINGS['port_scan_threshold']}"
        ttk.Label(main_frame, text=settings_info, font=('Arial', 10)).pack(pady=5)

        ttk.Label(main_frame, text="Сетевой Защитник",
                 font=('Arial', 16, 'bold')).pack(pady=10)

        stats_frame = ttk.LabelFrame(main_frame, text="Статистика", padding="10") # фрейм статистики
        stats_frame.pack(fill='x', pady=5)

        self.stats_text = tk.Text(stats_frame, height=3, width=50)
        self.stats_text.pack()

        control_frame = ttk.LabelFrame(main_frame, text="Управление", padding="10") # панель управления
        control_frame.pack(fill='x', pady=5)

        ttk.Button(control_frame, text="Начать мониторинг",
                  command=self.start_monitoring).pack(side='left', padx=5)
        ttk.Button(control_frame, text="Остановить мониторинг",
                  command=self.stop_monitoring).pack(side='left', padx=5)
        ttk.Button(control_frame, text="Быстрое сканирование",
                  command=self.quick_scan).pack(side='left', padx=5)

        notebook = ttk.Notebook(main_frame) # создание вкладок
        notebook.pack(fill='both', expand=True, pady=10)

        # НОВАЯ ВКЛАДКА: Все IP
        all_ips_frame = ttk.Frame(notebook, padding="10")
        notebook.add(all_ips_frame, text="Все IP")

        # Создаем Treeview для отображения всех IP
        columns = ('IP', 'Статус', 'Пакеты', 'Первое появление', 'Последняя активность')
        self.all_ips_tree = ttk.Treeview(all_ips_frame, columns=columns, show='headings', height=15)

        # Настраиваем заголовки
        for col in columns:
            self.all_ips_tree.heading(col, text=col)
            self.all_ips_tree.column(col, width=120)

        # Добавляем прокрутку
        scrollbar_all_ips = ttk.Scrollbar(all_ips_frame, orient="vertical", command=self.all_ips_tree.yview)
        self.all_ips_tree.configure(yscrollcommand=scrollbar_all_ips.set)

        self.all_ips_tree.pack(fill='both', expand=True, side='left')
        scrollbar_all_ips.pack(fill='y', side='right')

        # Кнопки для управления всеми IP
        all_ips_buttons_frame = ttk.Frame(all_ips_frame)
        all_ips_buttons_frame.pack(fill='x', pady=5)

        ttk.Button(all_ips_buttons_frame, text="Заблокировать выбранный",
                  command=self.block_selected_all_ips).pack(side='left', padx=2)
        ttk.Button(all_ips_buttons_frame, text="Обновить список",
                  command=self.update_all_ips_list).pack(side='left', padx=2)

        suspicious_frame = ttk.Frame(notebook, padding="10")
        notebook.add(suspicious_frame, text="Подозрительные IP")

        suspicious_list_frame = ttk.Frame(suspicious_frame)
        suspicious_list_frame.pack(fill='both', expand=True)

        listbox_frame = ttk.Frame(suspicious_list_frame)
        listbox_frame.pack(fill='both', expand=True, side='left')

        ttk.Label(listbox_frame, text="Выберите IP для блокировки:").pack(anchor='w')

        # Фрейм для Listbox и деталей
        details_frame = ttk.Frame(listbox_frame)
        details_frame.pack(fill='both', expand=True)

        # Listbox для IP-адресов
        ip_frame = ttk.Frame(details_frame)
        ip_frame.pack(fill='x', pady=5)
        ttk.Label(ip_frame, text="IP-адреса:").pack(anchor='w')
        self.suspicious_listbox = tk.Listbox(ip_frame, selectmode=tk.SINGLE, height=6)
        self.suspicious_listbox.pack(fill='x', pady=2)
        self.suspicious_listbox.bind('<<ListboxSelect>>', self.on_ip_select)  # привязка события выбора

        # Текстовое поле для отображения причин
        reasons_frame = ttk.Frame(details_frame)
        reasons_frame.pack(fill='both', expand=True, pady=5)
        ttk.Label(reasons_frame, text="Причины подозрительности:").pack(anchor='w')
        self.reasons_text = scrolledtext.ScrolledText(reasons_frame, height=4, wrap=tk.WORD)
        self.reasons_text.pack(fill='both', expand=True)

        scrollbar_suspicious = ttk.Scrollbar(ip_frame, orient="vertical", command=self.suspicious_listbox.yview)
        scrollbar_suspicious.pack(side='right', fill='y')
        self.suspicious_listbox.configure(yscrollcommand=scrollbar_suspicious.set)

        suspicious_buttons_frame = ttk.Frame(suspicious_list_frame)
        suspicious_buttons_frame.pack(fill='y', side='right', padx=5)

        ttk.Button(suspicious_buttons_frame, text="Заблокировать выбранный",
                  command=self.block_selected_suspicious).pack(pady=2, fill='x')
        ttk.Button(suspicious_buttons_frame, text="Заблокировать все",
                  command=self.block_all).pack(pady=2, fill='x')
        ttk.Button(suspicious_buttons_frame, text="Очистить список",
                  command=self.clear_threats).pack(pady=2, fill='x')

        blocked_frame = ttk.Frame(notebook, padding="10") # вкладка с заблокированными айпи
        notebook.add(blocked_frame, text="Заблокированные IP")

        blocked_list_frame = ttk.Frame(blocked_frame)
        blocked_list_frame.pack(fill='both', expand=True)

        blocked_listbox_frame = ttk.Frame(blocked_list_frame)
        blocked_listbox_frame.pack(fill='both', expand=True, side='left')

        ttk.Label(blocked_listbox_frame, text="Выберите IP для разблокировки:").pack(anchor='w')
        self.blocked_listbox = tk.Listbox(blocked_listbox_frame, selectmode=tk.SINGLE, height=10)
        self.blocked_listbox.pack(fill='both', expand=True, pady=5)

        scrollbar_blocked = ttk.Scrollbar(blocked_listbox_frame, orient="vertical", command=self.blocked_listbox.yview)
        scrollbar_blocked.pack(side='right', fill='y')
        self.blocked_listbox.configure(yscrollcommand=scrollbar_blocked.set)

        blocked_buttons_frame = ttk.Frame(blocked_list_frame)
        blocked_buttons_frame.pack(fill='y', side='right', padx=5)

        ttk.Button(blocked_buttons_frame, text="Разблокировать выбранный",
                  command=self.unblock_selected).pack(pady=2, fill='x')
        ttk.Button(blocked_buttons_frame, text="Разблокировать все",
                  command=self.unblock_all).pack(pady=2, fill='x')
        ttk.Button(blocked_buttons_frame, text="Обновить список",
                  command=self.update_blocked_list).pack(pady=2, fill='x')

    def update_all_ips_list(self): # обновление списка всех IP
        # Очищаем дерево
        for item in self.all_ips_tree.get_children():
            self.all_ips_tree.delete(item)

        # Добавляем все IP
        for ip, info in self.guard.all_ips.items():
            status_text = {
                'normal': 'Обычный',
                'suspicious': 'Подозрительный',
                'blocked': 'Заблокированный'
            }.get(info['status'], 'Неизвестно')

            first_seen = time.strftime('%H:%M:%S', time.localtime(info['first_seen']))
            last_seen = time.strftime('%H:%M:%S', time.localtime(info['last_seen']))

            self.all_ips_tree.insert('', 'end', values=(
                ip,
                status_text,
                info['packet_count'],
                first_seen,
                last_seen
            ))

    def block_selected_all_ips(self): # блокировка выбранного IP из вкладки "Все IP"
        selection = self.all_ips_tree.selection()
        if selection:
            item = selection[0]
            ip = self.all_ips_tree.item(item)['values'][0]
            if self.guard.block_ip(ip):
                self.log_message(f"Заблокирован: {ip} (ICMP Host Unreachable отправлен)")
                self.update_all_ips_list()
                self.update_blocked_list()
        else:
            messagebox.showwarning("Предупреждение", "Выберите IP для блокировки")

    def on_ip_select(self, event): # обработчик выбора IP
        selected_indices = self.suspicious_listbox.curselection()
        if selected_indices:
            ip_with_reason = self.suspicious_listbox.get(selected_indices[0])
            ip = ip_with_reason.split(' - ')[0]  # извлекаем чистый IP
            self.display_reasons(ip)

    def display_reasons(self, ip): # отображение причин для выбранного IP
        self.reasons_text.delete(1.0, tk.END)
        if ip in self.guard.suspicious_ips:
            reasons = self.guard.suspicious_ips[ip]
            if reasons:
                for i, reason in enumerate(reasons, 1):
                    self.reasons_text.insert(tk.END, f"{i}. {reason}\n")
            else:
                self.reasons_text.insert(tk.END, "Причины не указаны")
        else:
            self.reasons_text.insert(tk.END, "IP не найден в списке подозрительных")

    def start_monitoring(self):
        self.guard.start_monitoring()
        self.log_message("Мониторинг запущен")

    def stop_monitoring(self):
        self.guard.stop_monitoring()
        self.log_message("Мониторинг остановлен")

    def quick_scan(self):
        self.log_message(f"Быстрое сканирование запущено на {SETTINGS['scan_duration']} секунд...")
        scan_thread = self.guard.quick_scan(SETTINGS['scan_duration'])
        self.check_scan_complete(scan_thread)

    def check_scan_complete(self, scan_thread):
        if scan_thread.is_alive():
            self.root.after(100, lambda: self.check_scan_complete(scan_thread))
        else:
            self.log_message("Быстрое сканирование завершено")
            self.update_threats_list()

    def block_selected_suspicious(self): # блокировка выбранного подозрительного IP
        selected_indices = self.suspicious_listbox.curselection()
        if selected_indices:
            ip_with_reason = self.suspicious_listbox.get(selected_indices[0])
            ip = ip_with_reason.split(' - ')[0]  # извлекаем чистый IP
            if self.guard.block_ip(ip):
                if ip in self.guard.suspicious_ips:
                    del self.guard.suspicious_ips[ip]  # удаляем из подозрительных
                self.log_message(f"Заблокирован: {ip} (ICMP Host Unreachable отправлен)")
                self.update_threats_list()
                self.update_blocked_list()
                self.update_all_ips_list()
        else:
            messagebox.showwarning("Предупреждение", "Выберите IP для блокировки")

    def block_all(self): # блокировка всех подозрительных IP
        for ip in list(self.guard.suspicious_ips.keys()):
            if self.guard.block_ip(ip):
                self.log_message(f"Заблокирован: {ip} (ICMP Host Unreachable отправлен)")

        self.guard.suspicious_ips.clear()
        self.update_threats_list()
        self.update_blocked_list()
        self.update_all_ips_list()

    def unblock_selected(self): # разблокировка выбранного IP
        selected_indices = self.blocked_listbox.curselection()
        if selected_indices:
            ip = self.blocked_listbox.get(selected_indices[0])
            if self.guard.unblock_ip(ip):
                self.log_message(f"Разблокирован: {ip}")
                self.update_blocked_list()
                self.update_all_ips_list()
        else:
            messagebox.showwarning("Предупреждение", "Выберите IP для разблокировки")

    def unblock_all(self): # разблокировка всех IP
        for ip in list(self.guard.blocked_ips):
            if self.guard.unblock_ip(ip):
                self.log_message(f"Разблокирован: {ip}")
        self.update_blocked_list()
        self.update_all_ips_list()

    def clear_threats(self): # очистка списка угроз
        self.guard.suspicious_ips.clear()
        self.update_threats_list()
        self.reasons_text.delete(1.0, tk.END)  # очищаем поле причин
        self.log_message("Список угроз очищен")
        self.update_all_ips_list()

    def update_display(self): # обновление отображения
        stats = self.guard.stats
        self.stats_text.delete(1.0, tk.END)
        self.stats_text.insert(tk.END,
            f"Всего пакетов: {stats['total_packets']}\n"
            f"Заблокировано пакетов: {stats['blocked_packets']}\n"
            f"Обнаружено угроз: {stats['threats']}"
        )

        # Списки угроз и заблокированных IP
        self.update_threats_list()
        self.update_blocked_list()
        self.update_all_ips_list()

        # Следующее обновление
        self.root.after(1000, self.update_display)

    def update_threats_list(self): # обновление списка подозрительных IP
        self.suspicious_listbox.delete(0, tk.END)
        if self.guard.suspicious_ips:
            for ip, reasons in self.guard.suspicious_ips.items():
                main_reason = reasons[0] if reasons else "Неизвестная причина"
                display_text = f"{ip} - {main_reason}"
                self.suspicious_listbox.insert(tk.END, display_text)
        else:
            self.suspicious_listbox.insert(tk.END, "Угроз не обнаружено")
            self.reasons_text.delete(1.0, tk.END)  # очищаем поле причин

    def update_blocked_list(self): # обновление списка заблокированных IP
        self.blocked_listbox.delete(0, tk.END)
        if self.guard.blocked_ips:
            for ip in sorted(self.guard.blocked_ips):
                self.blocked_listbox.insert(tk.END, ip)
        else:
            self.blocked_listbox.insert(tk.END, "Заблокированных IP нет")

    def log_message(self, message): # логирование сообщений
        timestamp = time.strftime("%H:%M:%S")
        print(f"[{timestamp}] {message}")

    def run(self): # запуск приложения
        if os.geteuid() != 0:
            messagebox.showerror("Ошибка", "Запустите с sudo: sudo python3 simple_guard.py")
            return
        try:
            self.root.mainloop()
        finally:
            self.guard.stop_monitoring()

if __name__ == "__main__":
    app = SimpleGuardGUI()
    app.run()
