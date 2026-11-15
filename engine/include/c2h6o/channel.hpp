// c2h6o/engine/include/c2h6o/channel.hpp
// 传输层抽象（第 2 层）：屏蔽 Linux Unix domain socket 与 Windows named pipe 的差异。
// 只做"字节流"搬运，不关心记录语义；记录解析在 event_codec 中统一处理。

#pragma once

#include <cstddef>
#include <memory>
#include <string>

namespace c2h6o {

class Channel {
public:
    virtual ~Channel() = default;

    // 服务端形态：Linux bind+listen+accept；Windows 建命名管道并等待客户端。
    virtual bool open(std::string* err) = 0;

    // 读取最多 cap 字节。返回 true 表示读到了 got>0 字节；false 表示出错或 EOF，
    // 具体由 err 是否为空区分：err 为空 = 正常 EOF（对端关闭）。
    virtual bool recv(void* buf, std::size_t cap, std::size_t* got, std::string* err) = 0;

    virtual void close() = 0;
};

// spec 形如：
//   unix:/tmp/c2h6o-events.sock   （Linux）
//   pipe:c2h6o-events            （Windows，实际路径 \\.\pipe\c2h6o-events）
std::unique_ptr<Channel> make_channel(const std::string& spec);

}  // namespace c2h6o
