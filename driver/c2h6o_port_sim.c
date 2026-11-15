/* c2h6o/driver/c2h6o_port_sim.c
 * Linux 侧端口模拟实现：Unix domain socket 客户端。
 * 与 Windows 的真 FltSendMessage 语义对齐：单条定长记录、失败即返回错误、不重试丢弃。
 */

#include "c2h6o_port_sim.h"
#include "c2h6o_sha256.h"   /* v2：command_line_hash 与内核侧保持同一算法 */

#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int c2h6o_sim_connect(const char* socket_path) {
    if (socket_path == NULL) return C2H6O_SIM_ERR;
    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return C2H6O_SIM_ERR;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(socket_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return C2H6O_SIM_ERR;
    }
    strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        close(fd);
        return C2H6O_SIM_ERR;
    }
    return fd;
}

int c2h6o_sim_send(int fd, const C2H6OEvent* ev) {
    if (fd < 0 || ev == NULL) return C2H6O_SIM_ERR;
    const unsigned char* p = (const unsigned char*)ev;
    size_t sent = 0;
    while (sent < C2H6O_EVENT_SIZE) {
        const ssize_t n = send(fd, p + sent, C2H6O_EVENT_SIZE - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return C2H6O_SIM_ERR;
        }
        if (n == 0) return C2H6O_SIM_ERR;
        sent += (size_t)n;
    }
    return C2H6O_SIM_OK;
}

void c2h6o_sim_close(int fd) {
    if (fd >= 0) close(fd);
}

/* 可选自测入口：-DC2H6O_PORT_SIM_MAIN 时编译出一个可执行模拟器，
 * 用于手工验证"驱动侧模拟 → consumer"链路（第 3 层 Linux 分支的活证据）。
 *
 * 两种模式：
 *   port_sim <socket-path>            客户端模式：连接 consumer 的监听 socket
 *   port_sim --listen <socket-path>   服务端模式：模拟"内核端口"，供 consumer 用
 *                                     fltport: 通道主动连接（任务 3 的验收路径）
 */
#ifdef C2H6O_PORT_SIM_MAIN
#include <stdio.h>

static int send_demo_events(int fd) {
    C2H6OEvent ev;
    const char* cmd = "vssadmin delete shadows /all /quiet";

    memset(&ev, 0, sizeof(ev));
    ev.magic = C2H6O_EVENT_MAGIC;
    ev.version = (uint16_t)C2H6O_EVENT_VERSION;
    ev.size_bytes = (uint16_t)C2H6O_EVENT_SIZE;
    ev.kind = C2H6O_KIND_PROCESS_START;
    ev.seq = 1;
    strncpy(ev.subject, "sim-dropper.exe", sizeof(ev.subject) - 1);
    strncpy(ev.command_line_digest, cmd, sizeof(ev.command_line_digest) - 1);
    c2h6o_sha256(cmd, strlen(cmd), ev.command_line_hash);
    if (c2h6o_sim_send(fd, &ev) != 0) return 1;

    memset(&ev, 0, sizeof(ev));
    ev.magic = C2H6O_EVENT_MAGIC;
    ev.version = (uint16_t)C2H6O_EVENT_VERSION;
    ev.size_bytes = (uint16_t)C2H6O_EVENT_SIZE;
    ev.kind = C2H6O_KIND_SERVICE_INSTALL;
    ev.seq = 2;
    ev.flags = C2H6O_FLAG_UNSIGNED_IMAGE;
    strncpy(ev.subject, "sim-dropper.exe", sizeof(ev.subject) - 1);
    strncpy(ev.object, "HKLM\\SYSTEM\\CurrentControlSet\\Services\\evil", sizeof(ev.object) - 1);
    return c2h6o_sim_send(fd, &ev);
}

/* 模拟内核端口：监听并接受一个客户端（consumer），发完即关闭。 */
static int sim_listen(const char* socket_path) {
    const int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(socket_path) >= sizeof(addr.sun_path)) { close(lfd); return -1; }
    strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);
    unlink(socket_path);
    if (bind(lfd, (struct sockaddr*)&addr, sizeof(addr)) != 0) { close(lfd); return -1; }
    if (listen(lfd, 1) != 0) { close(lfd); return -1; }
    const int fd = accept(lfd, NULL, NULL);
    close(lfd);
    return fd;
}

int main(int argc, char** argv) {
    int listen_mode = 0;
    const char* path = NULL;
    if (argc >= 3 && strcmp(argv[1], "--listen") == 0) {
        listen_mode = 1;
        path = argv[2];
    } else if (argc >= 2) {
        path = argv[1];
    }
    if (path == NULL) {
        fprintf(stderr, "usage: %s <socket-path> | --listen <socket-path>\n", argv[0]);
        return 2;
    }

    int fd = listen_mode ? sim_listen(path) : c2h6o_sim_connect(path);
    if (fd < 0) {
        fprintf(stderr, "%s failed: %s\n", listen_mode ? "listen" : "connect", strerror(errno));
        return 3;
    }

    if (send_demo_events(fd) != 0) {
        c2h6o_sim_close(fd);
        fprintf(stderr, "send failed\n");
        return 4;
    }
    c2h6o_sim_close(fd);
    printf("port_sim: sent 2 records (%s mode)\n", listen_mode ? "listen" : "connect");
    return 0;
}
#endif
