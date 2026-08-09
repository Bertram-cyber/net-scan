#include <iostream>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>
#include <unordered_map>
#include <winsock2.h>
#include <ws2tcpip.h>

#pragma comment(lib, "ws2_32.lib")

std::mutex coutMutex;
std::atomic<int> openCount(0);

// Helper function to resolve common TCP port numbers to service names
std::string getServiceName(int port) {
    static const std::unordered_map<int, std::string> knownPorts = {
        {21, "FTP"}, {22, "SSH"}, {23, "Telnet"}, {25, "SMTP"},
        {53, "DNS"}, {80, "HTTP"}, {110, "POP3"}, {135, "MSRPC"},
        {139, "NetBIOS"}, {143, "IMAP"}, {443, "HTTPS"}, {445, "Microsoft-DS (SMB)"},
        {1433, "MSSQL"}, {3306, "MySQL"}, {3389, "RDP"}, {5432, "PostgreSQL"},
        {8080, "HTTP-Proxy"}
    };

    auto it = knownPorts.find(port);
    if (it != knownPorts.end()) {
        return it->second;
    }
    return "Unknown Service";
}

bool isPortOpen(const std::string& ip, int port, int timeoutMs = 200) {
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        return false;
    }

    DWORD timeout = timeoutMs;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));

    sockaddr_in serverAddr;
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(port);
    inet_pton(AF_INET, ip.c_str(), &serverAddr.sin_addr);

    int result = connect(sock, (struct sockaddr*)&serverAddr, sizeof(serverAddr));
    closesocket(sock);

    return (result == 0);
}

void scanWorker(std::string ip, int startPort, int endPort) {
    for (int port = startPort; port <= endPort; ++port) {
        if (isPortOpen(ip, port)) {
            std::string service = getServiceName(port);
            std::lock_guard<std::mutex> lock(coutMutex);
            std::cout << "[+] Port " << port << " is OPEN (" << service << ")\n";
            openCount++;
        }
    }
}

int main(int argc, char* argv[]) {
    std::cout << "=========================================\n";
    std::cout << "   NetScan — Multithreaded TCP Scanner   \n";
    std::cout << "=========================================\n\n";

    if (argc < 4) {
        std::cout << "Usage: netscan <target_ip> <start_port> <end_port> [threads]\n";
        std::cout << "Example: .\\netscan.exe 127.0.0.1 1 1024 20\n";
        return 1;
    }

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        std::cerr << "Error: WSAStartup failed.\n";
        return 1;
    }

    std::string targetIp = argv[1];
    int startPort = std::stoi(argv[2]);
    int endPort = std::stoi(argv[3]);
    int numThreads = (argc >= 5) ? std::stoi(argv[4]) : 10;

    if (startPort > endPort || startPort < 1 || endPort > 65535) {
        std::cerr << "Error: Invalid port range (Must be 1-65535).\n";
        WSACleanup();
        return 1;
    }

    std::cout << "Scanning " << targetIp << " (Ports " << startPort << " - " << endPort 
              << ") using " << numThreads << " threads...\n\n";

    std::vector<std::thread> threads;
    int totalPorts = endPort - startPort + 1;
    int portsPerThread = totalPorts / numThreads;
    int remainingPorts = totalPorts % numThreads;

    int currentStart = startPort;

    for (int i = 0; i < numThreads; ++i) {
        int currentEnd = currentStart + portsPerThread - 1;
        if (i == numThreads - 1) {
            currentEnd += remainingPorts;
        }

        if (currentStart <= currentEnd) {
            threads.emplace_back(scanWorker, targetIp, currentStart, currentEnd);
        }
        currentStart = currentEnd + 1;
    }

    for (auto& t : threads) {
        if (t.joinable()) {
            t.join();
        }
    }

    std::cout << "\nScan complete. Found " << openCount << " open port(s).\n";

    WSACleanup();
    return 0;
}