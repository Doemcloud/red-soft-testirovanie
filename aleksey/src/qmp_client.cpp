#include "qmp_client.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdexcept>
#include <cstring>
#include <sstream>

QmpClient::QmpClient(const std::string& socket_path) {
    fd_ = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd_ < 0) throw std::runtime_error("socket() failed");

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, socket_path.c_str(), sizeof(addr.sun_path) - 1);

    if (connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0)
        throw std::runtime_error("connect() to " + socket_path + " failed");
    _handshake();
}

QmpClient::QmpClient(const std::string& host, int port) {
    fd_ = socket(AF_INET, SOCK_STREAM, 0);
    if (fd_ < 0) throw std::runtime_error("socket() failed");

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) <= 0)
        throw std::runtime_error("Invalid address: " + host);

    if (connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0)
        throw std::runtime_error("connect() to " + host + " failed");
    _handshake();
}

QmpClient::~QmpClient() {
    if (fd_ >= 0) close(fd_);
}

void QmpClient::_handshake() {
    _recv_line();
    _send(R"({"execute": "qmp_capabilities"})");
    _recv_line();
}

std::string QmpClient::execute(const std::string& cmd_json) {
    _send(cmd_json);
    return _recv_line();
}

std::string QmpClient::savevm(const std::string& name) {
    return execute(R"({"execute":"human-monitor-command","arguments":{"command-line":"savevm )" + name + R"("}})");
}

std::string QmpClient::loadvm(const std::string& name) {
    return execute(R"({"execute":"human-monitor-command","arguments":{"command-line":"loadvm )" + name + R"("}})");
}

std::string QmpClient::list_snapshots() {
    return execute(R"({"execute":"human-monitor-command","arguments":{"command-line":"info snapshots"}})");
}

std::string QmpClient::quit() {
    return execute(R"({"execute":"quit"})");
}

std::string QmpClient::guest_exec(const std::string& path,
                                   const std::vector<std::string>& args) {
    std::ostringstream ss;
    ss << R"({"execute":"guest-exec","arguments":{"path":")" << path << R"(","arg":[)";
    for (size_t i = 0; i < args.size(); ++i) {
        if (i) ss << ",";
        ss << "\"" << args[i] << "\"";
    }
    ss << R"(],"capture-output":true}})";
    return execute(ss.str());
}

void QmpClient::_send(const std::string& data) {
    std::string msg = data + "\n";
    if (send(fd_, msg.c_str(), msg.size(), 0) < 0)
        throw std::runtime_error("send() failed");
}

std::string QmpClient::_recv_line() {
    std::string result;
    char ch;
    while (true) {
        ssize_t n = recv(fd_, &ch, 1, 0);
        if (n <= 0) throw std::runtime_error("recv() failed or connection closed");
        if (ch == '\n') break;
        result += ch;
    }
    return result;
}
