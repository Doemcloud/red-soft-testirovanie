/*
 * vulnerable_server.c — намеренно уязвимый HTTP-сервер для демонстрации РСТ.
 *
 * Уязвимости:
 *   1. Path Traversal — GET /files?name=../../etc/passwd
 *   2. Command Injection — GET /exec?cmd=ls;cat /etc/shadow
 *   3. Buffer Overflow — длинный заголовок Host переполняет буфер
 *   4. Information Disclosure — /status отдаёт внутренние данные
 *
 * Компиляция: gcc -g -o vuln_server vulnerable_server.c
 * Запуск:     ./vuln_server 8080
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>

#define BUF_SIZE 1024
#define MAX_PATH 256

// Уязвимость: буфер фиксированного размера для hostname
char g_hostname[64];
char g_config_path[MAX_PATH] = "/etc/vuln_server.conf";

void load_config(const char* path) {
    FILE* f = fopen(path, "r");
    if (!f) { perror("config"); return; }
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        // parse config...
    }
    fclose(f);
}

// Уязвимость 1: Path Traversal
void handle_files(int client_fd, const char* name) {
    char filepath[MAX_PATH];
    // НЕТ ПРОВЕРКИ — можно выйти за пределы директории
    snprintf(filepath, sizeof(filepath), "/var/www/files/%s", name);
    FILE* f = fopen(filepath, "r");
    if (!f) {
        dprintf(client_fd, "HTTP/1.0 404 Not Found\r\n\r\nFile not found\n");
        return;
    }
    char buf[4096];
    size_t n;
    dprintf(client_fd, "HTTP/1.0 200 OK\r\n\r\n");
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        write(client_fd, buf, n);
    fclose(f);
}

// Уязвимость 2: Command Injection
void handle_exec(int client_fd, const char* cmd) {
    char command[512];
    // НЕТ САНИТИЗАЦИИ — прямая подстановка в system()
    snprintf(command, sizeof(command), "echo 'Running: %s' && %s", cmd, cmd);
    FILE* p = popen(command, "r");
    if (!p) {
        dprintf(client_fd, "HTTP/1.0 500 Error\r\n\r\nExec failed\n");
        return;
    }
    char buf[4096];
    dprintf(client_fd, "HTTP/1.0 200 OK\r\n\r\n");
    while (fgets(buf, sizeof(buf), p))
        write(client_fd, buf, strlen(buf));
    pclose(p);
}

// Уязвимость 3: Buffer Overflow через Host header
void parse_headers(const char* request) {
    const char* host = strstr(request, "Host: ");
    if (host) {
        host += 6;
        // НЕТ ПРОВЕРКИ ДЛИНЫ — strcpy в 64-байтный буфер
        char* end = strchr(host, '\r');
        if (end) {
            size_t len = end - host;
            memcpy(g_hostname, host, len);  // OVERFLOW если len > 64
            g_hostname[len] = '\0';
        }
    }
}

// Уязвимость 4: Information Disclosure
void handle_status(int client_fd) {
    dprintf(client_fd,
        "HTTP/1.0 200 OK\r\n\r\n"
        "hostname: %s\n"
        "config: %s\n"
        "pid: %d\n"
        "uid: %d\n",
        g_hostname, g_config_path, getpid(), getuid());
}

void handle_request(int client_fd) {
    char buf[BUF_SIZE];
    ssize_t n = read(client_fd, buf, sizeof(buf) - 1);
    if (n <= 0) return;
    buf[n] = '\0';

    parse_headers(buf);

    if (strncmp(buf, "GET /files?name=", 16) == 0) {
        char* name = buf + 16;
        char* end = strchr(name, ' ');
        if (end) *end = '\0';
        handle_files(client_fd, name);
    } else if (strncmp(buf, "GET /exec?cmd=", 14) == 0) {
        char* cmd = buf + 14;
        char* end = strchr(cmd, ' ');
        if (end) *end = '\0';
        handle_exec(client_fd, cmd);
    } else if (strncmp(buf, "GET /status", 11) == 0) {
        handle_status(client_fd);
    } else {
        dprintf(client_fd, "HTTP/1.0 200 OK\r\n\r\nVulnerable Server v1.0\n");
    }
}

int main(int argc, char* argv[]) {
    int port = argc > 1 ? atoi(argv[1]) : 8080;
    load_config(g_config_path);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
        .sin_addr.s_addr = INADDR_ANY
    };
    bind(srv, (struct sockaddr*)&addr, sizeof(addr));
    listen(srv, 10);

    printf("Listening on port %d\n", port);

    while (1) {
        int client = accept(srv, NULL, NULL);
        if (client < 0) continue;
        if (fork() == 0) {
            close(srv);
            handle_request(client);
            close(client);
            exit(0);
        }
        close(client);
    }
}
