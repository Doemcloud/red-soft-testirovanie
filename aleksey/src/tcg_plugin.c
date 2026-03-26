/*
 * rst_plugin.c — QEMU TCG Plugin для РСТ.
 *
 * Собирает: исполненные базовые блоки, обращения к памяти.
 * Отправляет батчами в Ольгу по HTTP.
 *
 * Сборка:  gcc -shared -fPIC -o rst_plugin.so tcg_plugin.c $(pkg-config --cflags qemu-plugin)
 * Запуск:  qemu-system-x86_64 -plugin rst_plugin.so,arg=olga_url=http://host:8080,arg=session=abc ...
 */

#include <qemu-plugin.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

#define BATCH_SIZE 1024
#define URL_MAX    256
#define SESSION_MAX 64

static char g_olga_url[URL_MAX] = "http://localhost:8080";
static char g_session_id[SESSION_MAX] = "default";

typedef enum { EVT_BB, EVT_MEM } EventType;

typedef struct {
    EventType type;
    uint64_t  vaddr;
    uint32_t  size;
    uint8_t   is_write;
    uint64_t  insn_count;
} PluginEvent;

static PluginEvent     g_batch[BATCH_SIZE];
static int             g_batch_pos = 0;
static pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
static uint64_t        g_insn_count = 0;

static void flush_batch(void);
static void send_json(const char* json);

static void vcpu_tb_exec(unsigned int cpu_index, void* userdata) {
    struct qemu_plugin_tb* tb = (struct qemu_plugin_tb*)userdata;
    uint64_t vaddr = qemu_plugin_tb_vaddr(tb);
    size_t n_insns = qemu_plugin_tb_n_insns(tb);

    pthread_mutex_lock(&g_mutex);
    g_insn_count += n_insns;

    if (g_batch_pos < BATCH_SIZE) {
        g_batch[g_batch_pos++] = (PluginEvent){
            .type = EVT_BB, .vaddr = vaddr,
            .size = (uint32_t)qemu_plugin_tb_size(tb),
            .is_write = 0, .insn_count = g_insn_count,
        };
    }
    if (g_batch_pos >= BATCH_SIZE) flush_batch();
    pthread_mutex_unlock(&g_mutex);
}

static void vcpu_mem_access(unsigned int cpu_index, qemu_plugin_meminfo_t info,
                             uint64_t vaddr, void* userdata) {
    pthread_mutex_lock(&g_mutex);
    if (g_batch_pos < BATCH_SIZE) {
        g_batch[g_batch_pos++] = (PluginEvent){
            .type = EVT_MEM, .vaddr = vaddr,
            .size = qemu_plugin_mem_size_shift(info),
            .is_write = qemu_plugin_mem_is_store(info) ? 1 : 0,
            .insn_count = g_insn_count,
        };
    }
    if (g_batch_pos >= BATCH_SIZE) flush_batch();
    pthread_mutex_unlock(&g_mutex);
}

static void vcpu_tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb* tb) {
    qemu_plugin_register_vcpu_tb_exec_cb(tb, vcpu_tb_exec, QEMU_PLUGIN_CB_NO_REGS, tb);

    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn* insn = qemu_plugin_tb_get_insn(tb, i);
        qemu_plugin_register_vcpu_mem_cb(insn, vcpu_mem_access,
            QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_RW, NULL);
    }
}

static void plugin_exit(qemu_plugin_id_t id, void* userdata) {
    pthread_mutex_lock(&g_mutex);
    if (g_batch_pos > 0) flush_batch();
    pthread_mutex_unlock(&g_mutex);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                            const qemu_info_t* info,
                                            int argc, char** argv) {
    for (int i = 0; i < argc; i++) {
        if (strncmp(argv[i], "olga_url=", 9) == 0)
            strncpy(g_olga_url, argv[i] + 9, URL_MAX - 1);
        else if (strncmp(argv[i], "session=", 8) == 0)
            strncpy(g_session_id, argv[i] + 8, SESSION_MAX - 1);
    }

    fprintf(stderr, "[rst_plugin] olga=%s session=%s\n", g_olga_url, g_session_id);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans);
    qemu_plugin_register_atexit_cb(id, plugin_exit, NULL);
    return 0;
}

static void flush_batch(void) {
    if (g_batch_pos == 0) return;

    static char buf[BATCH_SIZE * 80 + 256];
    int pos = 0;
    pos += snprintf(buf + pos, sizeof(buf) - pos,
                    "{\"session\":\"%s\",\"events\":[", g_session_id);

    for (int i = 0; i < g_batch_pos; i++) {
        PluginEvent* e = &g_batch[i];
        if (i > 0) buf[pos++] = ',';
        if (e->type == EVT_BB) {
            pos += snprintf(buf + pos, sizeof(buf) - pos,
                "{\"t\":\"bb\",\"va\":%llu,\"sz\":%u,\"ic\":%llu}",
                (unsigned long long)e->vaddr, e->size, (unsigned long long)e->insn_count);
        } else {
            pos += snprintf(buf + pos, sizeof(buf) - pos,
                "{\"t\":\"mem\",\"va\":%llu,\"sz\":%u,\"w\":%d,\"ic\":%llu}",
                (unsigned long long)e->vaddr, e->size, e->is_write,
                (unsigned long long)e->insn_count);
        }
    }
    pos += snprintf(buf + pos, sizeof(buf) - pos, "]}");
    g_batch_pos = 0;
    send_json(buf);
}

static void send_json(const char* json) {
    static char url[URL_MAX + 32];
    snprintf(url, sizeof(url), "%s/internal/tcg_events", g_olga_url);

    FILE* f = tmpfile();
    if (!f) return;
    fputs(json, f);
    rewind(f);

    int fd = fileno(f);
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
        "curl -s -X POST -H 'Content-Type: application/json' "
        "--data-binary @/proc/self/fd/%d '%s' > /dev/null 2>&1", fd, url);
    system(cmd);
    fclose(f);
}
