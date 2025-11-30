#include <iostream>
#include <fstream>
#include <string>
#include <chrono>
#include <thread>
#include <cstdlib>
#include <ctime>

int main() {
    // Читаем конфиг
    std::ifstream config("/etc/backup.conf");
    std::string source_dir, backup_dir;
    int interval = 60;
    
    std::string line;
    while (std::getline(config, line)) {
        if (line.find("SOURCE_DIR=") == 0) 
            source_dir = line.substr(11);
        else if (line.find("BACKUP_DIR=") == 0) 
            backup_dir = line.substr(11);
        else if (line.find("INTERVAL=") == 0) 
            interval = std::stoi(line.substr(9));
    }
    config.close();
    
    // Основной цикл
    while (true) {
        // Получаем время для имени файла
        std::time_t now = std::time(nullptr);
        std::tm* tm = std::localtime(&now);
        char time_str[20];
        std::strftime(time_str, sizeof(time_str), "%Y%m%d_%H%M%S", tm);
        
        // Создаем команду для бэкапа
        std::string backup_name = std::string(backup_dir) + "/backup_" + time_str + ".tar.gz";
        std::string command = "tar -czf " + backup_name + " -C " + 
                             source_dir + " . 2>/dev/null";
        
        // Выполняем бэкап
        std::system(command.c_str());
        
        // Ждем
        std::this_thread::sleep_for(std::chrono::seconds(interval));
    }
    
    return 0;
}
