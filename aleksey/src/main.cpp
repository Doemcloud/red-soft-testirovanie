/**
 * aleksey — CLI для управления QEMU через QMP.
 *
 * Использование:
 *   aleksey <endpoint> <command> [args]
 *   endpoint: /path/to/qmp.sock | host:port
 *
 * Команды:
 *   start <image> <session_id> [olga_url] [ram]
 *   savevm <name>
 *   loadvm <name>
 *   snapshots
 *   quit
 *   exec <json>
 *   guest <path> [args...]
 */

#include "qmp_client.h"
#include <iostream>
#include <string>
#include <vector>
#include <cstdlib>
#include <unistd.h>

static void usage(const char* prog) {
    std::cerr << "Usage: " << prog << " <endpoint> <command> [args]\n";
}

static pid_t launch_qemu(const std::string& image, const std::string& qmp_sock,
                          const std::string& session_id, const std::string& olga_url,
                          const std::string& ram) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        std::string plugin_arg = "rst_plugin.so,olga_url=" + olga_url + ",session=" + session_id;
        std::vector<const char*> argv = {
            "qemu-system-x86_64",
            "-m",      ram.c_str(),
            "-hda",    image.c_str(),
            "-qmp",    ("unix:" + qmp_sock + ",server,nowait").c_str(),
            "-plugin", plugin_arg.c_str(),
            "-device", "virtio-serial",
            "-chardev","socket,id=agent0,host=localhost,port=9999,server,nowait",
            "-device", "virtserialport,chardev=agent0,name=rst.agent.0",
            "-netdev", "user,id=net0,hostfwd=tcp::2222-:22",
            "-device", "virtio-net,netdev=net0",
            "-nographic",
            nullptr
        };
        execvp("qemu-system-x86_64", const_cast<char* const*>(argv.data()));
        _exit(1);
    }
    return pid;
}

static QmpClient* make_client(const std::string& endpoint) {
    auto pos = endpoint.rfind(':');
    if (pos != std::string::npos && endpoint[0] != '/') {
        try {
            int port = std::stoi(endpoint.substr(pos + 1));
            return new QmpClient(endpoint.substr(0, pos), port);
        } catch (...) {}
    }
    return new QmpClient(endpoint);
}

int main(int argc, char* argv[]) {
    if (argc < 3) { usage(argv[0]); return 1; }

    std::string endpoint = argv[1];
    std::string command  = argv[2];

    if (command == "start") {
        if (argc < 5) { usage(argv[0]); return 1; }
        std::string image      = argv[3];
        std::string session_id = argv[4];
        std::string olga_url   = argc > 5 ? argv[5] : "http://localhost:8080";
        std::string ram        = argc > 6 ? argv[6] : "2G";

        pid_t pid = launch_qemu(image, endpoint, session_id, olga_url, ram);
        if (pid < 0) return 1;
        std::cout << "{\"pid\":" << pid << ",\"qmp_sock\":\"" << endpoint << "\"}\n";
        return 0;
    }

    try {
        QmpClient* client = make_client(endpoint);
        std::string result;

        if      (command == "savevm"    && argc >= 4) result = client->savevm(argv[3]);
        else if (command == "loadvm"    && argc >= 4) result = client->loadvm(argv[3]);
        else if (command == "snapshots")              result = client->list_snapshots();
        else if (command == "quit")                   result = client->quit();
        else if (command == "exec"      && argc >= 4) result = client->execute(argv[3]);
        else if (command == "guest"     && argc >= 4) {
            std::vector<std::string> args;
            for (int i = 4; i < argc; i++) args.push_back(argv[i]);
            result = client->guest_exec(argv[3], args);
        } else {
            std::cerr << "Unknown command or missing args: " << command << "\n";
            delete client; return 1;
        }

        std::cout << result << "\n";
        delete client;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
}
