# NetScan — Multithreaded TCP Port Scanner

NetScan is a fast command-line TCP port scanner written in C++17 for Windows using Winsock2 and `std::thread`.

## Features
- **Multithreaded Execution:** Distributes port ranges across user-configurable worker threads.
- **Service Detection:** Automatically maps open ports to standard service names (e.g., SMB, MSRPC, HTTP, SSH).
- **Socket Timeouts:** Configured non-blocking socket timeout rules to avoid hanging on filtered/closed ports.

## Build & Usage

### Compilation
```powershell
g++ -std=c++17 main.cpp -o netscan.exe -lws2_32