#pragma once
#include <string>
#include <vector>

/// QMP-клиент для QEMU. Подключение по Unix-сокету или TCP.
class QmpClient {
public:
    explicit QmpClient(const std::string& socket_path);
    QmpClient(const std::string& host, int port);
    ~QmpClient();

    std::string execute(const std::string& cmd_json);
    std::string savevm(const std::string& name);
    std::string loadvm(const std::string& name);
    std::string list_snapshots();
    std::string quit();
    std::string guest_exec(const std::string& path, const std::vector<std::string>& args);

private:
    int fd_ = -1;
    void _handshake();
    void _send(const std::string& data);
    std::string _recv_line();
};
