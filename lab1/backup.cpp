#include <iostream>
#include <fstream>
#include <string>
#include <chrono>
#include <thread>
#include <cstdlib>
#include <ctime>
#include <syslog.h>
#include <signal.h>
#include <unistd.h>
#include <sys/stat.h>

volatile sig_atomic_t stop_flag = 0; // глобальная переменная-флаг, volatile - компилятор не оптимизирует переменную

void signal_handler(int signal) { // обработчик сигналов
    if (signal == SIGTERM) {
        syslog(LOG_INFO, "Получен сигнал остановки"); // логирует факт получения сигнала
        stop_flag = 1;
    }
}

int main() {
    openlog("backup", LOG_PID | LOG_CONS, LOG_DAEMON); // инициализация системного журнала
    signal(SIGTERM, signal_handler); // регистрация обработчика сигнала
    pid_t pid = getpid(); // получение айди процесса
    syslog(LOG_INFO, "Демон резервного копирования запущен (PID: %d)", pid); //запись в системный журнало о запуске демона

    std::ofstream pid_file("/var/run/backup.pid"); // создание PID-файла
    if (pid_file.is_open()) {
        pid_file << pid << std::endl;
        pid_file.close();
    }

    std::ifstream config("/etc/backup.conf"); // открываем конфигурационный файл
    std::string source_dir, backup_dir;
    int interval = 60;
    int backup_count = 0;

    std::string line;
    while (std::getline(config, line)) { // читаем конфиг построчно
        if (line.find("SOURCE_DIR=") == 0)
            source_dir = line.substr(11);
        else if (line.find("BACKUP_DIR=") == 0)
            backup_dir = line.substr(11);
        else if (line.find("INTERVAL=") == 0)
            interval = std::stoi(line.substr(9)); // преобразуем строку в число
    }
    config.close(); // закрываем конфигурационный файл

    syslog(LOG_INFO, "Загружены настройки: SOURCE_DIR=%s, BACKUP_DIR=%s, INTERVAL=%d",  source_dir.c_str(), backup_dir.c_str(), interval); // логируем загруженные настройки

    std::ofstream status_file("/tmp/backup-status.txt"); // создание файла статуса с начальными значениями
    status_file << "STATUS: RUNNING\n";
    status_file << "LAST_BACKUP: -\n";
    status_file << "BACKUP_COUNT: 0\n";
    status_file.close();

    while (!stop_flag) { // бесконечный цикл, пока флаг остановки не установлен
        std::time_t now = std::time(nullptr); // получаем системное время
        std::tm* tm = std::localtime(&now); // преобразуем в локальную
        char time_str[20];
        std::strftime(time_str, sizeof(time_str), "%Y%m%d_%H%M%S", tm); // форматируем время в строку

        std::string backup_name = std::string(backup_dir) + "/backup_" + time_str + ".tar.gz"; // создаем имя файла для бэкапа
        std::string command = "tar -czf " + backup_name + " -C " + source_dir + " . 2>/dev/null"; // создаем команду для арихивирования файлов

        syslog(LOG_INFO, "Начинаю создание резервной копии: %s", backup_name.c_str()); // логируем начала создания бэкапа
        int result = std::system(command.c_str());
        backup_count++;

        std::ofstream status_file("/tmp/backup-status.txt"); // обновляем файл статуса
        status_file << "STATUS: RUNNING\n";
        status_file << "LAST_BACKUP: " << time_str << "\n";
        status_file << "BACKUP_COUNT: " << backup_count << "\n";
        status_file << "LAST_RESULT: " << (result == 0 ? "SUCCESS" : "FAILED") << "\n";
        status_file.close();

        if (result == 0) {
            syslog(LOG_INFO, "Резервная копия успешно создана: %s", backup_name.c_str());
        } else {
            syslog(LOG_ERR, "Ошибка при создании резервной копии. Код ошибки: %d", result);
        } // логирование результата операции
        for (int i = 0; i < interval && !stop_flag; i++) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        } //  ожидание следующего цикла с проверкой флага остановки
    }

    syslog(LOG_INFO, "Демон резервного копирования остановлен"); // логируем остановку демона
    std::remove("/var/run/backup.pid");
    closelog();
    return 0;
}
