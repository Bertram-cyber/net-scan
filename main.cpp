#include <iostream>
#include <vector>
#include <thread>
#include <mutex>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <map>
#include <string>
#include <algorithm>

#pragma comment(lib, "ws2_32.lib")

std::mutex printMutex;

std::string getServiceName(int port) {
    static std::map<int, std::string> services = {
        {21, "FTP"}, {22, "SSH"}, {23, "Telnet"}, {25, "SMTP"},
        {53, "DNS"}, {80, "HTTP"}, {110, "POP3"}, {135, "MSRPC"},
        {139, "NetBIOS"}, {143, "IMAP"}, {443, "HTTPS"}, {445, "Microsoft-DS (SMB)"},
        {1433, "MSSQL"}, {3306, "MySQL"}, {3389, "RDP"}, {8080, "HTTP-Proxy"}
    };
    auto it = services.find(port);
    return (it != services.end()) ? it->second : "Unknown Service";
}

std::string grabBanner(const std::string& ip, int port) {
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return "";

    DWORD timeout = 1000; // 1 second timeout
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));

    sockaddr_in server{};
    server.sin_family = AF_INET;
    server.sin_port = htons(port);
    inet_pton(AF_INET, ip.c_str(), &server.sin_addr);

    if (connect(sock, (sockaddr*)&server, sizeof(server)) == SOCKET_ERROR) {
        closesocket(sock);
        return "";
    }

    // Probe HTTP ports to trigger a header response
    if (port == 80 || port == 8080) {
        std::string req = "HEAD / HTTP/1.1\r\nHost: " + ip + "\r\nConnection: close\r\n\r\n";
        send(sock, req.c_str(), static_cast<int>(req.length()), 0);
    }

    char buffer[256] = {0};
    int bytes = recv(sock, buffer, sizeof(buffer) - 1, 0);
    closesocket(sock);

    if (bytes > 0) {
        buffer[bytes] = '\0';
        std::string banner(buffer);
        std::replace(banner.begin(), banner.end(), '\r', ' ');
        std::replace(banner.begin(), banner.end(), '\n', ' ');
        return banner.substr(0, 45);
    }
    return "";
}

void scanPort(const std::string& ip, int port) {
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return;

    DWORD timeout = 1500;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));

    sockaddr_in server{};
    server.sin_family = AF_INET;
    server.sin_port = htons(port);
    inet_pton(AF_INET, ip.c_str(), &server.sin_addr);

    if (connect(sock, (sockaddr*)&server, sizeof(server)) != SOCKET_ERROR) {
        std::string service = getServiceName(port);
        std::string banner = grabBanner(ip, port);

        std::lock_guard<std::mutex> lock(printMutex);
        std::cout << "[+] Port " << port << " is OPEN (" << service << ")";
        if (!banner.empty()) {
            std::cout << " --> Banner: \"" << banner << "...\"";
        }
        std::cout << "\n";
    }
    closesocket(sock);
}

void workerThread(const std::string& ip, const std::vector<int>& ports) {
    for (int port : ports) {
        scanPort(ip, port);
    }
}

int main(int argc, char* argv[]) {
    if (argc < 4) {
        std::cout << "Usage: .\\netscan.exe <IP> <StartPort> <EndPort> [Threads]\n";
        return 1;
    }

    std::string targetIp = argv[1];
    int startPort = std::stoi(argv[2]);
    int endPort = std::stoi(argv[3]);
    int threadCount = (argc >= 5) ? std::stoi(argv[4]) : 10;

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) return 1;

    std::cout << "========================================\n";
    std::cout << "   NetScan - Multithreaded TCP Scanner  \n";
    std::cout << "========================================\n\n";
    std::cout << "Scanning " << targetIp << " (Ports " << startPort << " - " << endPort << ") with banner grabbing...\n\n";

    std::vector<std::thread> threads;
    std::vector<std::vector<int>> threadPorts(threadCount);

    int portIdx = 0;
    for (int port = startPort; port <= endPort; ++port) {
        threadPorts[portIdx % threadCount].push_back(port);
        portIdx++;
    }

    for (int i = 0; i < threadCount; ++i) {
        threads.emplace_back(workerThread, targetIp, std::ref(threadPorts[i]));
    }

    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }

    WSACleanup();
    std::cout << "\nScan complete.\n";
    return 0;
}