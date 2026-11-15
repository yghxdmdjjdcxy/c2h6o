// c2h6o/engine/win/channel_win.cpp
// Windows 传输实现：命名管道（服务端 = 消费端）。
// 与 Linux 端 UnixSocketChannel 语义对齐：open() 等一个生产者连入；EOF 时 recv 返回 false 且 err 为空。
//
// 说明：本文件只能在 Windows（或 mingw 交叉编译）下编译；Linux 构建不会包含它。

#include "c2h6o/channel.hpp"

#ifdef _MSC_VER
#include "c2h6o_port_client.h"
#endif

#ifdef _WIN32

#include <windows.h>

#include <algorithm>
#include <cstring>

namespace c2h6o {
namespace {

class WinPipeChannel final : public Channel {
public:
    explicit WinPipeChannel(std::string name) : name_(std::move(name)) {}
    ~WinPipeChannel() override { close(); }

    bool open(std::string* err) override {
        const std::string full = "\\\\.\\pipe\\" + name_;
        pipe_ = ::CreateNamedPipeA(full.c_str(),
                                   PIPE_ACCESS_INBOUND,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                   1,              // 单实例：一个消费端
                                   0,              // 输出缓冲（入站管道不用）
                                   64 * 1024,      // 输入缓冲
                                   0,
                                   nullptr);
        if (pipe_ == INVALID_HANDLE_VALUE) {
            *err = "CreateNamedPipe failed, GetLastError=" + std::to_string(::GetLastError());
            return false;
        }
        if (!::ConnectNamedPipe(pipe_, nullptr) &&
            ::GetLastError() != ERROR_PIPE_CONNECTED) {
            *err = "ConnectNamedPipe failed, GetLastError=" + std::to_string(::GetLastError());
            return false;
        }
        return true;
    }

    bool recv(void* buf, std::size_t cap, std::size_t* got, std::string* err) override {
        *got = 0;
        DWORD n = 0;
        if (!::ReadFile(pipe_, buf, static_cast<DWORD>(cap), &n, nullptr)) {
            const DWORD e = ::GetLastError();
            if (e == ERROR_BROKEN_PIPE || e == ERROR_PIPE_NOT_CONNECTED) {
                return false;   // 正常 EOF：生产者关闭
            }
            *err = "ReadFile failed, GetLastError=" + std::to_string(e);
            return false;
        }
        if (n == 0) return false;
        *got = static_cast<std::size_t>(n);
        return true;
    }

    void close() override {
        if (pipe_ != INVALID_HANDLE_VALUE) {
            ::DisconnectNamedPipe(pipe_);
            ::CloseHandle(pipe_);
            pipe_ = INVALID_HANDLE_VALUE;
        }
    }

private:
    std::string name_;
    HANDLE pipe_{INVALID_HANDLE_VALUE};
};

}  // namespace

#ifdef _MSC_VER
// MSVC 构建才具备 fltlib：fltport 走真正的 FilterConnectCommunicationPort。
// 需要把 driver/c2h6o_port_client_win.c 加入项目并链接 fltlib.lib（见 5.6）。
class WinFltPortChannel final : public Channel {
public:
    explicit WinFltPortChannel(std::string name) : name_(std::move(name)) {}
    ~WinFltPortChannel() override { close(); }

    bool open(std::string* err) override {
        const char* port = name_.empty() ? "\\C2H6OEventPort" : name_.c_str();
        // 策略 A：有限超时 + probe（禁止 INFINITE，避免驱动卸载时永久阻塞）
        client_ = c2h6o_port_client_create(port, C2H6O_PORT_DEFAULT_TIMEOUT_MS);
        if (client_ == nullptr) { *err = "fltport: create failed"; return false; }
        const int st = c2h6o_port_client_connect(client_);
        if (st != C2H6O_PORT_OK) {
            *err = std::string("fltport connect: ") + c2h6o_port_status_name(st);
            c2h6o_port_client_destroy(client_);
            client_ = nullptr;
            return false;
        }
        return true;
    }

    bool recv(void* buf, std::size_t cap, std::size_t* got, std::string* err) override {
        *got = 0;
        if (client_ == nullptr) { *err = "fltport: not connected"; return false; }
        for (;;) {
            if (off_ < len_) {
                const std::size_t n = (cap < len_ - off_) ? cap : (len_ - off_);
                std::memcpy(buf, record_ + off_, n);
                off_ += n;
                *got = n;
                return true;
            }
            C2H6OEvent ev;
            const int st = c2h6o_port_client_recv(client_, &ev);
            if (st == C2H6O_PORT_ERR_TIMEOUT) {
                // 策略 A：探测端口存活；活着继续等，死了按正常 EOF 退出。
                const int probe = c2h6o_port_client_probe(client_);
                if (probe == C2H6O_PORT_ERR_DISCONNECTED) return false;
                if (probe != C2H6O_PORT_OK) {
                    *err = std::string("fltport probe: ") + c2h6o_port_status_name(probe);
                    return false;
                }
                continue;
            }
            if (st == C2H6O_PORT_ERR_DISCONNECTED || st == C2H6O_PORT_ERR_TRUNCATED) {
                return false;
            }
            if (st != C2H6O_PORT_OK) {
                *err = std::string("fltport recv: ") + c2h6o_port_status_name(st);
                return false;
            }
            std::memcpy(record_, &ev, sizeof(ev));
            len_ = sizeof(ev);
            const std::size_t n = (cap < len_) ? cap : len_;
            std::memcpy(buf, record_, n);
            off_ = n;
            *got = n;
            return true;
        }
    }

    void close() override {
        if (client_ != nullptr) {
            c2h6o_port_client_destroy(client_);
            client_ = nullptr;
        }
        len_ = off_ = 0;
    }

private:
    std::string name_;
    c2h6o_port_client* client_{nullptr};
    unsigned char record_[C2H6O_EVENT_SIZE_V2]{};
    std::size_t len_{0};
    std::size_t off_{0};
};
#endif  // _MSC_VER

std::unique_ptr<Channel> make_channel(const std::string& spec) {
    if (spec.rfind("pipe:", 0) == 0) {
        return std::make_unique<WinPipeChannel>(spec.substr(5));
    }
    if (spec.rfind("fltport:", 0) == 0) {
#ifdef _MSC_VER
        return std::make_unique<WinFltPortChannel>(spec.substr(8));
#else
        return nullptr;   // mingw 无 fltlib.h：Windows 客户端的真实编译只能走 MSVC/WDK
#endif
    }
    return nullptr;
}

}  // namespace c2h6o

#endif  // _WIN32
