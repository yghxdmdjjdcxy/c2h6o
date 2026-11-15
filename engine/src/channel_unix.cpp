// c2h6o/engine/src/channel_unix.cpp
// Linux 传输实现：Unix domain socket（SOCK_STREAM，单客户端）。
// 语义：open() 阻塞等待一个生产者连上来；recv() 读到 EOF 返回 false 且 err 为空。

#include "c2h6o/channel.hpp"

#include "c2h6o_port_client.h"   // 第 3 层客户端接口（Linux 实现为 Unix socket 模拟）

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace c2h6o {
namespace {

class UnixSocketChannel final : public Channel {
public:
    explicit UnixSocketChannel(std::string path) : path_(std::move(path)) {}

    bool open(std::string* err) override {
        ::unlink(path_.c_str());   // 清掉上次异常退出的残留 socket 文件
        listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (listen_fd_ < 0) {
            *err = std::string("socket(): ") + std::strerror(errno);
            return false;
        }
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        if (path_.size() >= sizeof(addr.sun_path)) {
            *err = "socket path too long: " + path_;
            return false;
        }
        std::strncpy(addr.sun_path, path_.c_str(), sizeof(addr.sun_path) - 1);
        ::unlink(path_.c_str());
        if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
            *err = std::string("bind(): ") + std::strerror(errno);
            return false;
        }
        if (::listen(listen_fd_, 1) < 0) {
            *err = std::string("listen(): ") + std::strerror(errno);
            return false;
        }
        conn_fd_ = ::accept(listen_fd_, nullptr, nullptr);
        if (conn_fd_ < 0) {
            *err = std::string("accept(): ") + std::strerror(errno);
            return false;
        }
        return true;
    }

    bool recv(void* buf, std::size_t cap, std::size_t* got, std::string* err) override {
        *got = 0;
        const ssize_t n = ::recv(conn_fd_, buf, cap, 0);
        if (n < 0) {
            if (errno == EINTR) return true;   // 被信号打断，让调用方重试
            *err = std::string("recv(): ") + std::strerror(errno);
            return false;
        }
        if (n == 0) return false;              // 对端关闭 → 正常 EOF（err 保持空）
        *got = static_cast<std::size_t>(n);
        return true;
    }

    void close() override {
        if (conn_fd_ >= 0) { ::close(conn_fd_); conn_fd_ = -1; }
        if (listen_fd_ >= 0) { ::close(listen_fd_); listen_fd_ = -1; }
        ::unlink(path_.c_str());
    }

    ~UnixSocketChannel() override { close(); }

private:
    std::string path_;
    int listen_fd_{-1};
    int conn_fd_{-1};
};

// fltport：消费端作为**客户端**连"内核端口"（Linux 上用 port_sim 的 socket 模拟）。
// 语义与 Windows 的 FilterConnectCommunicationPort 对齐：
//   - open 连接失败 → 端口不存在/权限不足（带原因）
//   - recv 一次取一条完整记录，再按字节流切片交给 consumer 的帧解析
//   - 对端关闭 → 正常 EOF（err 为空），与 unix 通道一致
class FltPortChannel final : public Channel {
public:
    explicit FltPortChannel(std::string path) : path_(std::move(path)) {}
    ~FltPortChannel() override { close(); }

    bool open(std::string* err) override {
        // 策略 A：有限超时 + 超时后 probe；不能用 0（无限等待会在驱动卸载时永久阻塞）
        client_ = c2h6o_port_client_create(path_.c_str(),
                                           C2H6O_PORT_DEFAULT_TIMEOUT_MS);
        if (client_ == nullptr) {
            *err = "fltport: create failed";
            return false;
        }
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
        if (client_ == nullptr) {
            *err = "fltport: not connected";
            return false;
        }
        for (;;) {
            // 先消费上一条记录剩下的字节（consumer 按 8 字节头 + 体分段读）
            if (off_ < len_) {
                const std::size_t n = std::min(cap, len_ - off_);
                std::memcpy(buf, record_ + off_, n);
                off_ += n;
                *got = n;
                return true;
            }

            C2H6OEvent ev;
            const int st = c2h6o_port_client_recv(client_, &ev);
            if (st == C2H6O_PORT_ERR_TIMEOUT) {
                // 策略 A：超时不是 EOF。探测端口；活着就继续等，死了才算对端关闭。
                const int probe = c2h6o_port_client_probe(client_);
                if (probe == C2H6O_PORT_ERR_DISCONNECTED) return false;
                if (probe != C2H6O_PORT_OK) {
                    *err = std::string("fltport probe: ") + c2h6o_port_status_name(probe);
                    return false;
                }
                continue;
            }
            if (st == C2H6O_PORT_ERR_DISCONNECTED || st == C2H6O_PORT_ERR_TRUNCATED) {
                return false;   // 正常 EOF（驱动卸载/生产者关闭）
            }
            if (st != C2H6O_PORT_OK) {
                *err = std::string("fltport recv: ") + c2h6o_port_status_name(st);
                return false;
            }
            std::memcpy(record_, &ev, sizeof(ev));
            len_ = sizeof(ev);
            off_ = 0;
            const std::size_t n = std::min(cap, len_);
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
    std::string path_;
    c2h6o_port_client* client_{nullptr};
    unsigned char record_[C2H6O_EVENT_SIZE_V2]{};
    std::size_t len_{0};
    std::size_t off_{0};
};

}  // namespace

std::unique_ptr<Channel> make_channel(const std::string& spec) {
    if (spec.rfind("unix:", 0) == 0) {
        return std::make_unique<UnixSocketChannel>(spec.substr(5));
    }
    if (spec.rfind("fltport:", 0) == 0) {
        return std::make_unique<FltPortChannel>(spec.substr(8));
    }
    return nullptr;   // 本平台不支持其他 scheme（pipe: 由 Windows 实现提供）
}

}  // namespace c2h6o
