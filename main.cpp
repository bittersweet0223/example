#include "des_utils.h"
#include "tcp_chat.h"

#include <iostream>
#include <string>

//修改
int main(int argc, char* argv[]) {
    try {
        bool rsa_debug = false;
        for (int i = 1; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--rsa-debug") {
                rsa_debug = true;
            } else if (arg == "-h" || arg == "--help") {
                std::cout << "Usage: " << argv[0] << " [--rsa-debug]" << std::endl;
                return 0;
            }
        }
        std::cout << "\033[1;34m";
        std::cout << "========================================" << std::endl;
        std::cout << "   RSA + DES TCP Chat (lab2)" << std::endl;
        std::cout << "   Role: s=Server, c=Client" << std::endl;
        std::cout << "========================================" << std::endl;
        std::cout << "\033[0m";
        std::cout << "Client or Server?" << std::endl;
        std::string mode;
        std::getline(std::cin, mode);

        DesCipher cipher("00000000");
        TcpChat chat(cipher, rsa_debug);

        const unsigned short port = 9090;

        if (!mode.empty() && (mode[0] == 's' || mode[0] == 'S')) {
            chat.RunAsServer(port);
        } else if (!mode.empty() && (mode[0] == 'c' || mode[0] == 'C')) {
            std::cout << "Please input the server address:" << std::endl;
            std::string ip;
            std::getline(std::cin, ip);
            chat.RunAsClient(ip, port);
        } else {
            std::cout << "Invalid mode. Use s or c." << std::endl;
            return 1;
        }

        std::cout << "\033[1;34m[System] Chat ended.\033[0m" << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
