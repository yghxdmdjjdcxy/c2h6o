// c2h6o/engine/include/c2h6o/event.hpp
// 事件模型：分析引擎的输入。纯数据结构，不依赖任何平台头文件。
// 设计原则：引擎只消费"已采集的观察结果"，自身不做采集、不触碰系统特权接口。

#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace c2h6o {

// 事件类型：覆盖典型的多阶段行为链环节。
enum class EventKind : std::uint8_t {
    kProcessStart = 0,   // 进程创建
    kProcessExit,        // 进程退出
    kFileWrite,          // 文件写入（含落盘路径）
    kFileDelete,         // 文件删除
    kRegistryWrite,      // 注册表写入（仅记录键路径，不含值内容）
    kNetworkConnect,     // 出站连接（仅记录目标 host:port 与解析结果）
    kImageLoad,          // 模块加载（含未签名标记）
    kPrivilegeChange,    // 权限变更（提权、令牌调整）
    kServiceInstall,     // 服务/启动项安装
    kUnknown
};

// 一条观察事件。
struct Event {
    std::uint64_t seq{0};          // 单调递增序号
    std::uint64_t timestamp_ms{0}; // 相对采集起点的毫秒偏移（不依赖墙钟，避免时区问题）
    std::uint32_t pid{0};
    std::uint32_t ppid{0};
    EventKind kind{EventKind::kUnknown};
    std::string subject;           // 主体：进程映像名或模块名
    std::string object;            // 客体：文件路径 / 注册表键 / 目标地址
    std::string detail;            // 自由文本细节（v2 来自 command_line_digest；超长截断）
    bool unsigned_image{false};    // 映像是否未签名（仅标记，不参与验签）
    // v2 协议：命令行摘要是否被截断。分析员必须能区分"完整"与"截断"，
    // 否则会把"没看到"误当成"没发生"（见 docs/event-format.md）。
    bool command_line_truncated{false};
    // v2 协议：命令行**全文**的 SHA-256。即使 detail 被截断，hash 仍指向全文，
    // 用于跨事件关联/去重；v1 记录该数组全 0（无此字段）。
    std::array<std::uint8_t, 32> command_line_hash{};
};

// 事件批次：一次分析的输入单位。
struct EventBatch {
    std::string case_id;           // 案件/样本标识
    std::string host;              // 采集主机标识（脱敏后的别名）
    std::vector<Event> events;

    std::size_t size() const noexcept { return events.size(); }
};

}  // namespace c2h6o
