/* c2h6o/driver/c2h6o_port_sim.h
 * Linux 侧"通信端口"模拟（第 3 层的非 Windows 分支）。
 * 内核端在 Linux 上不存在，因此用与第 2 层完全相同的 Unix domain socket 传输，
 * 目的只是证明：驱动侧要发出的字节流，能被用户态 consumer 正确接收与解析。
 */
#ifndef C2H6O_PORT_SIM_H
#define C2H6O_PORT_SIM_H

#include "c2h6o_event.h"

#ifdef __cplusplus
extern "C" {
#endif

#define C2H6O_SIM_OK 0
#define C2H6O_SIM_ERR -1

/* 连接用户态 consumer 的 unix socket。返回 fd 或 -1。 */
int c2h6o_sim_connect(const char* socket_path);

/* 发送一条定长记录（内部处理 EINTR 与部分写）。返回 0 成功。 */
int c2h6o_sim_send(int fd, const C2H6OEvent* ev);

void c2h6o_sim_close(int fd);

#ifdef __cplusplus
}
#endif

#endif /* C2H6O_PORT_SIM_H */
