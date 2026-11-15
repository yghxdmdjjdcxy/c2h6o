/* c2h6o/driver/c2h6o_port_client_win.c
 *
 * Windows 实现：FilterConnectCommunicationPort + FilterGetMessage（fltlib）。
 * ⚠️ 只能在 Windows + VS/WDK 下编译：mingw-w64 8.0.0 不含 fltlib.h。
 *    本文件**不进入** Linux/mingw 构建；Linux 侧验收只做"缺头文件即失败"的语法检查记录。
 *
 * 错误处理约定：
 *   - HRESULT 用 HRESULT_FROM_WIN32 比较，不要拿裸数字比；
 *   - 超时用 OVERLAPPED + WaitForSingleObject 实现（FilterGetMessage 本身无超时参数）；
 *   - 驱动卸载 → ERROR_OPERATION_ABORTED / ERROR_INVALID_HANDLE → DISCONNECTED。
 */

#ifdef _MSC_VER

#include "c2h6o_port_client.h"

#include <windows.h>
#include <fltlib.h>

#include <stdlib.h>
#include <string.h>

struct c2h6o_port_client {
    HANDLE handle;
    char   port_name[128];
    unsigned timeout_ms;
    int    connected;
};

/* FilterGetMessage 要求缓冲 = FILTER_MESSAGE_HEADER + 消息体，且按 8 字节对齐 */
typedef struct {
    FILTER_MESSAGE_HEADER header;
    C2H6OEvent            event;
} C2H6O_MESSAGE_BUFFER;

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

static int map_hresult(HRESULT hr) {
    if (hr == S_OK) return C2H6O_PORT_OK;
    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ||
        hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)) {
        return C2H6O_PORT_ERR_NOT_FOUND;
    }
    if (hr == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)) return C2H6O_PORT_ERR_ACCESS;
    if (hr == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) ||
        hr == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED) ||
        hr == HRESULT_FROM_WIN32(ERROR_BROKEN_PIPE)) {
        return C2H6O_PORT_ERR_DISCONNECTED;
    }
    return C2H6O_PORT_ERR_IO;
}

c2h6o_port_client* c2h6o_port_client_create(const char* port_name, unsigned timeout_ms) {
    if (port_name == NULL) return NULL;
    c2h6o_port_client* c = (c2h6o_port_client*)calloc(1, sizeof(*c));
    if (c == NULL) return NULL;
    strncpy(c->port_name, port_name, sizeof(c->port_name) - 1);
    c->timeout_ms = timeout_ms;
    c->handle = INVALID_HANDLE_VALUE;
    c->connected = 0;
    return c;
}

int c2h6o_port_client_connect(c2h6o_port_client* client) {
    if (client == NULL) return C2H6O_PORT_ERR_IO;

    wchar_t wide[160];
    if (MultiByteToWideChar(CP_ACP, 0, client->port_name, -1, wide,
                            (int)(sizeof(wide) / sizeof(wide[0]))) <= 0) {
        return C2H6O_PORT_ERR_IO;
    }

    HANDLE h = INVALID_HANDLE_VALUE;
    /* 参数：端口名、连接标志、安全上下文、上下文长度、连接上下文、输出句柄 */
    HRESULT hr = FilterConnectCommunicationPort(wide, 0, NULL, 0, NULL, &h);
    if (hr != S_OK) {
        client->handle = INVALID_HANDLE_VALUE;
        client->connected = 0;
        return map_hresult(hr);
    }
    client->handle = h;
    client->connected = 1;
    return C2H6O_PORT_OK;
}

int c2h6o_port_client_recv(c2h6o_port_client* client, C2H6OEvent* out) {
    if (client == NULL || out == NULL) return C2H6O_PORT_ERR_IO;
    if (!client->connected || client->handle == INVALID_HANDLE_VALUE) {
        return C2H6O_PORT_ERR_DISCONNECTED;
    }

    C2H6O_MESSAGE_BUFFER msg;
    memset(&msg, 0, sizeof(msg));

    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ov.hEvent == NULL) return C2H6O_PORT_ERR_NOMEM;

    int result = C2H6O_PORT_OK;
    HRESULT hr = FilterGetMessage(client->handle, &msg.header, sizeof(msg), &ov);
    if (hr == HRESULT_FROM_WIN32(ERROR_IO_PENDING)) {
        const DWORD wait_ms = (client->timeout_ms == 0) ? INFINITE : client->timeout_ms;
        const DWORD wait = WaitForSingleObject(ov.hEvent, wait_ms);
        if (wait == WAIT_TIMEOUT) {
            CancelIoEx(client->handle, &ov);
            result = C2H6O_PORT_ERR_TIMEOUT;
        } else if (wait != WAIT_OBJECT_0) {
            result = C2H6O_PORT_ERR_IO;
        } else {
            DWORD transferred = 0;
            if (!GetOverlappedResult(client->handle, &ov, &transferred, FALSE)) {
                const DWORD e = GetLastError();
                result = (e == ERROR_OPERATION_ABORTED || e == ERROR_INVALID_HANDLE)
                             ? C2H6O_PORT_ERR_DISCONNECTED
                             : C2H6O_PORT_ERR_IO;
            }
        }
    } else if (hr != S_OK) {
        result = map_hresult(hr);
    }

    if (result == C2H6O_PORT_OK) {
        /* ReplyLength 是"含头部"的总长度；不足一条完整事件即为截断 */
        if (msg.header.ReplyLength < sizeof(FILTER_MESSAGE_HEADER) + sizeof(C2H6OEvent)) {
            result = C2H6O_PORT_ERR_TRUNCATED;
        } else {
            memcpy(out, &msg.event, sizeof(C2H6OEvent));
        }
    }

    CloseHandle(ov.hEvent);
    if (result == C2H6O_PORT_ERR_DISCONNECTED) client->connected = 0;
    return result;
}

int c2h6o_port_client_probe(c2h6o_port_client* client) {
    if (client == NULL || !client->connected || client->handle == INVALID_HANDLE_VALUE) {
        return C2H6O_PORT_ERR_DISCONNECTED;
    }
    ULONG bytes = 0;
    /* 零长度消息，不要求回复。驱动可能以 STATUS_INVALID_PARAMETER 拒绝，
     * 那仍证明端口/句柄存在——只有句柄失效类错误才判 DISCONNECTED。 */
    HRESULT hr = FilterSendMessage(client->handle, NULL, 0, NULL, 0, &bytes);
    if (hr == S_OK) return C2H6O_PORT_OK;
    if (hr == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) ||
        hr == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED) ||
        hr == HRESULT_FROM_WIN32(ERROR_BROKEN_PIPE)) {
        return C2H6O_PORT_ERR_DISCONNECTED;
    }
    return C2H6O_PORT_OK;
}

int c2h6o_port_client_reconnect(c2h6o_port_client* client, unsigned attempts,
                                unsigned backoff_ms) {
    if (client == NULL) return C2H6O_PORT_ERR_IO;
    int last = C2H6O_PORT_ERR_NOT_FOUND;
    for (unsigned i = 0; i < attempts; ++i) {
        if (i > 0 && backoff_ms > 0) Sleep(backoff_ms * i);
        last = c2h6o_port_client_connect(client);
        if (last == C2H6O_PORT_OK) return last;
    }
    return last;
}

void c2h6o_port_client_destroy(c2h6o_port_client* client) {
    if (client == NULL) return;
    if (client->handle != INVALID_HANDLE_VALUE) {
        CloseHandle(client->handle);
        client->handle = INVALID_HANDLE_VALUE;
    }
    free(client);
}

#endif /* _MSC_VER */
