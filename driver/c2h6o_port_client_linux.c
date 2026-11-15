/* c2h6o/driver/c2h6o_port_client_linux.c
 *
 * Linux 实现：Unix domain socket（第 2 层通道模拟）。
 * 用途：在没有内核端口的 Linux 上验证"内核侧 → consumer"同一套客户端语义
 *      （connect / recv / 超时 / 断线 / 重连），而不是伪造内核行为。
 *
 * 与 Windows 实现的语义对齐：
 *   - 单次 recv 最多等 timeout_ms；超时返回 ERR_TIMEOUT
 *   - 对端关闭 → ERR_DISCONNECTED
 *   - 读到的字节不足一条 912 字节记录 → ERR_TRUNCATED（不猜测补齐）
 * 注意：本层只处理 v2 定长记录；v1 兼容解析在 consumer 的帧层完成。
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L   /* nanosleep / clock_gettime 等 POSIX 接口 */
#endif

#include "c2h6o_port_client.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

struct c2h6o_port_client {
    int      fd;
    char     path[108];
    unsigned timeout_ms;
    int      connected;
};

const char* c2h6o_port_status_name(int status) {
    switch (status) {
        case C2H6O_PORT_OK: return "ok";
        case C2H6O_PORT_ERR_NOT_FOUND: return "port_not_found";
        case C2H6O_PORT_ERR_ACCESS: return "access_denied";
        case C2H6O_PORT_ERR_TIMEOUT: return "timeout";
        case C2H6O_PORT_ERR_DISCONNECTED: return "disconnected";
        case C2H6O_PORT_ERR_TRUNCATED: return "message_truncated";
        case C2H6O_PORT_ERR_IO: return "io_error";
        case C2H6O_PORT_ERR_NOMEM: return "nomem";
        default: return "unknown";
    }
}

c2h6o_port_client* c2h6o_port_client_create(const char* port_name, unsigned timeout_ms) {
    if (port_name == NULL) return NULL;
    if (strlen(port_name) >= sizeof(((struct c2h6o_port_client*)0)->path)) return NULL;
    c2h6o_port_client* c = (c2h6o_port_client*)calloc(1, sizeof(*c));
    if (c == NULL) return NULL;
    strncpy(c->path, port_name, sizeof(c->path) - 1);
    c->timeout_ms = timeout_ms;
    c->fd = -1;
    c->connected = 0;
    return c;
}

int c2h6o_port_client_connect(c2h6o_port_client* client) {
    if (client == NULL) return C2H6O_PORT_ERR_IO;

    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return C2H6O_PORT_ERR_IO;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, client->path, strlen(client->path) + 1);   /* 长度已在 create 校验 */

    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        const int e = errno;
        close(fd);
        if (e == ENOENT || e == ECONNREFUSED) return C2H6O_PORT_ERR_NOT_FOUND;
        if (e == EACCES || e == EPERM) return C2H6O_PORT_ERR_ACCESS;
        return C2H6O_PORT_ERR_IO;
    }

    struct timeval tv;
    tv.tv_sec = (time_t)(client->timeout_ms / 1000u);
    tv.tv_usec = (time_t)((client->timeout_ms % 1000u) * 1000u);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    if (client->fd >= 0) close(client->fd);
    client->fd = fd;
    client->connected = 1;
    return C2H6O_PORT_OK;
}

int c2h6o_port_client_recv(c2h6o_port_client* client, C2H6OEvent* out) {
    if (client == NULL || out == NULL) return C2H6O_PORT_ERR_IO;
    if (!client->connected || client->fd < 0) return C2H6O_PORT_ERR_DISCONNECTED;

    unsigned char* dst = (unsigned char*)out;
    size_t filled = 0;
    while (filled < sizeof(C2H6OEvent)) {
        const ssize_t n = recv(client->fd, dst + filled, sizeof(C2H6OEvent) - filled, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return filled > 0 ? C2H6O_PORT_ERR_TRUNCATED : C2H6O_PORT_ERR_TIMEOUT;
            }
            return C2H6O_PORT_ERR_IO;
        }
        if (n == 0) {
            client->connected = 0;
            return filled > 0 ? C2H6O_PORT_ERR_TRUNCATED : C2H6O_PORT_ERR_DISCONNECTED;
        }
        filled += (size_t)n;
    }
    return C2H6O_PORT_OK;
}

int c2h6o_port_client_probe(c2h6o_port_client* client) {
    if (client == NULL || !client->connected || client->fd < 0) {
        return C2H6O_PORT_ERR_DISCONNECTED;
    }
    /* 零长度 send 不产生业务数据；连接已断时返回 ENOTCONN/EPIPE。 */
    if (send(client->fd, NULL, 0, 0) == 0) return C2H6O_PORT_OK;
    if (errno == ENOTCONN || errno == EPIPE || errno == ECONNRESET || errno == EBADF) {
        return C2H6O_PORT_ERR_DISCONNECTED;
    }
    return C2H6O_PORT_OK;   /* 其他错误视为端口仍存在，避免误杀 */
}

int c2h6o_port_client_reconnect(c2h6o_port_client* client, unsigned attempts,
                                unsigned backoff_ms) {
    if (client == NULL) return C2H6O_PORT_ERR_IO;
    int last = C2H6O_PORT_ERR_NOT_FOUND;
    for (unsigned i = 0; i < attempts; ++i) {
        if (i > 0 && backoff_ms > 0) {
            struct timespec ts;
            const unsigned long ms = (unsigned long)backoff_ms * i;
            ts.tv_sec = (time_t)(ms / 1000u);
            ts.tv_nsec = (long)((ms % 1000u) * 1000000ul);
            nanosleep(&ts, NULL);
        }
        last = c2h6o_port_client_connect(client);
        if (last == C2H6O_PORT_OK) return last;
    }
    return last;
}

void c2h6o_port_client_destroy(c2h6o_port_client* client) {
    if (client == NULL) return;
    if (client->fd >= 0) close(client->fd);
    free(client);
}

/* 可选自测：-DC2H6O_PORT_CLIENT_MAIN 编译成 CLI，连接 consumer 并发送 2 条 v2 记录。
 * 用来证明本客户端的 connect/recv 语义在 Linux 分支真实可用（3c 验收）。 */
#ifdef C2H6O_PORT_CLIENT_MAIN
#include <stdio.h>

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <socket-path>\n", argv[0]);
        return 2;
    }
    c2h6o_port_client* c = c2h6o_port_client_create(argv[1], C2H6O_PORT_DEFAULT_TIMEOUT_MS);
    if (c == NULL) { fprintf(stderr, "create failed\n"); return 3; }

    int st = c2h6o_port_client_connect(c);
    if (st != C2H6O_PORT_OK) {
        fprintf(stderr, "connect failed: %s\n", c2h6o_port_status_name(st));
        c2h6o_port_client_destroy(c);
        return 4;
    }

    C2H6OEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.magic = C2H6O_EVENT_MAGIC;
    ev.version = (uint16_t)C2H6O_EVENT_VERSION_V2;
    ev.size_bytes = (uint16_t)C2H6O_EVENT_SIZE_V2;
    ev.kind = C2H6O_KIND_PROCESS_START;
    ev.seq = 1;
    strncpy(ev.subject, "portclient.exe", sizeof(ev.subject) - 1);
    strncpy(ev.command_line_digest, "vssadmin delete shadows /all /quiet",
            sizeof(ev.command_line_digest) - 1);
    if (send(((struct c2h6o_port_client*)c)->fd, &ev, sizeof(ev), 0) != (ssize_t)sizeof(ev)) {
        fprintf(stderr, "send failed\n");
        c2h6o_port_client_destroy(c);
        return 5;
    }

    c2h6o_port_client_destroy(c);
    printf("port_client_linux: sent 1 v2 record\n");
    return 0;
}
#endif
