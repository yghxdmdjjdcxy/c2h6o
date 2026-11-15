/* c2h6o/driver/c2h6o_port_client.h
 *
 * 用户态"连接内核通信端口"的客户端接口（第 3 层 Windows 分支）。
 * 平台实现分离：
 *   - Windows : c2h6o_port_client_win.c —— FilterConnectCommunicationPort / FilterGetMessage（fltlib）
 *   - Linux   : c2h6o_port_client_linux.c —— Unix domain socket（第 2 层通道模拟，仅用于自测）
 *
 * 设计要点：
 *   - 错误码显式枚举，调用方能区分"端口不存在/权限不足/超时/断线/消息截断"，
 *     不允许把它们统一压成 -1——否则排障时无法定位。
 *   - 超时由调用方给定；内核回调路径不得阻塞，用户态 recv 也应可超时退出。
 *   - 断线重连是**显式**动作（reconnect），不在 recv 里偷偷重试：
 *     偷偷重试会掩盖"驱动已卸载"这一关键事实。
 */

#ifndef C2H6O_PORT_CLIENT_H
#define C2H6O_PORT_CLIENT_H

#include "c2h6o_event.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 状态码：负数表示错误，0 表示成功 */
#define C2H6O_PORT_OK               0
#define C2H6O_PORT_ERR_NOT_FOUND   (-1)  /* 端口不存在（驱动未加载/未创建端口） */
#define C2H6O_PORT_ERR_ACCESS      (-2)  /* 权限不足（非管理员 / 会话隔离） */
#define C2H6O_PORT_ERR_TIMEOUT     (-3)  /* 等待超时（本轮无事件） */
#define C2H6O_PORT_ERR_DISCONNECTED (-4) /* 对端关闭（驱动卸载 / 过滤管理器重启） */
#define C2H6O_PORT_ERR_TRUNCATED   (-5)  /* 消息长度不足一条完整记录 */
#define C2H6O_PORT_ERR_IO          (-6)  /* 其他 I/O 错误 */
#define C2H6O_PORT_ERR_NOMEM       (-7)  /* 内存分配失败 */

/* 状态码 → 稳定字符串（日志/回执用，勿改字面值） */
const char* c2h6o_port_status_name(int status);

/* 不透明句柄：由 create 分配，destroy 释放；内部布局按平台不同。 */
typedef struct c2h6o_port_client c2h6o_port_client;

/* port_name 形如 "\\C2H6OEventPort"（Windows）或 "/tmp/c2h6o-events.sock"（Linux 模拟）。
 * timeout_ms：单次 recv 的最长等待；0 表示**无限等待**（阻塞到有数据/断线），
 * 非零才是有界超时。两平台语义一致，避免"0 在 Windows 是立即返回"的陷阱。 */
c2h6o_port_client* c2h6o_port_client_create(const char* port_name, unsigned timeout_ms);

/* 建立连接。返回 C2H6O_PORT_OK / ERR_NOT_FOUND / ERR_ACCESS / ERR_IO。 */
int c2h6o_port_client_connect(c2h6o_port_client* client);

/* 默认接收超时（毫秒）。策略 A：有限超时 + 超时后探测端口存活。
 * 注意：0 仍表示无限等待，仅保留给显式需要"阻塞到底"的调用方；
 * fltport 通道固定使用本默认值，避免驱动卸载时永久阻塞。 */
#define C2H6O_PORT_DEFAULT_TIMEOUT_MS 5000u

/* 收一条记录。成功时 out 填满 912 字节（v2）；超时返回 ERR_TIMEOUT；
 * 对端关闭返回 ERR_DISCONNECTED；消息不足一条记录返回 ERR_TRUNCATED。 */
int c2h6o_port_client_recv(c2h6o_port_client* client, C2H6OEvent* out);

/* 零长度探测端口是否仍存活（策略 A 的超时分支调用）：
 *   - 返回 OK：句柄仍有效（端口存在；即使驱动拒绝零长度消息也算存活）
 *   - 返回 DISCONNECTED：句柄已失效（驱动卸载/端口关闭）
 * 不发送业务数据、不期望回复；只用于区分"暂时没事件"与"对端已死"。 */
int c2h6o_port_client_probe(c2h6o_port_client* client);

/* 显式重连：最多 attempts 次，第 n 次前等待 backoff_ms*n（线性退避）。
 * 返回最后一次尝试的状态码。 */
int c2h6o_port_client_reconnect(c2h6o_port_client* client, unsigned attempts,
                                unsigned backoff_ms);

void c2h6o_port_client_destroy(c2h6o_port_client* client);

#ifdef __cplusplus
}
#endif

#endif /* C2H6O_PORT_CLIENT_H */
