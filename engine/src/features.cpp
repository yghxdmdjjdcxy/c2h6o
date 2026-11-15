// c2h6o/engine/src/features.cpp
// 特征判定原语的实现。所有匹配均先转小写，避免大小写差异导致漏检。

#include "c2h6o/features.hpp"

#include <cstring>

namespace c2h6o {
namespace {

std::string lower(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c));
    }
    return out;
}

bool contains(const std::string& hay, const char* needle) {
    return hay.find(needle) != std::string::npos;
}

// 段边界匹配：dir 必须是完整目录段，而不是出现在别的名字中间。
// 例：dir="programdata" 命中 "c:\programdata\x"，但不命中 "c:\users\x\my-programdata\a"。
bool has_dir_segment(const std::string& s, const char* dir, char sep) {
    const std::string d(dir);
    if (d.empty()) return false;
    std::size_t pos = 0;
    while ((pos = s.find(d, pos)) != std::string::npos) {
        const bool left_ok = (pos == 0) || (s[pos - 1] == sep);
        const std::size_t end = pos + d.size();
        const bool right_ok = (end == s.size()) || (s[end] == sep);
        if (left_ok && right_ok) return true;
        pos = end;
    }
    return false;
}

// POSIX 目录必须是根目录下的完整前缀（/etc、/usr/lib/systemd、/boot），
// 避免 "/home/u/etc" 这种同名子目录误命中。
bool has_root_posix_dir(const std::string& s, const char* dir) {
    const std::string prefix = std::string("/") + dir;
    if (s == prefix) return true;
    return s.size() > prefix.size() && s.compare(0, prefix.size() + 1, prefix + "/") == 0;
}

}  // namespace

bool is_system_path(const std::string& path) {
    const std::string p = lower(path);

    // Windows 风格：把 '/' 归一成 '\'，按完整目录段匹配，且不要求出现在盘符之后，
    // 因为驱动器前缀可以是 C: / \\?\Volume{...} / UNC。
    std::string win = p;
    for (char& c : win) {
        if (c == '/') c = '\\';
    }
    static const char* kWinDirs[] = {
        "windows\\system32", "windows\\syswow64", "windows\\tasks",
        "windows\\system32\\drivers",
        "programdata", "start menu\\programs\\startup",
    };
    for (const char* d : kWinDirs) {
        if (has_dir_segment(win, d, '\\')) return true;
    }

    // POSIX 风格：只认根目录下的完整目录，避免同名子目录。
    static const char* kPosixDirs[] = {"etc", "usr/lib/systemd", "boot"};
    for (const char* d : kPosixDirs) {
        if (has_root_posix_dir(p, d)) return true;
    }
    return false;
}

bool is_log_path(const std::string& path) {
    const std::string p = lower(path);
    std::string win = p;
    for (char& c : win) {
        if (c == '/') c = '\\';
    }
    auto ends_with = [](const std::string& s, const char* suffix) {
        const std::size_t n = std::strlen(suffix);
        return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
    };
    // Windows 事件日志：精确到 winevt\logs 目录段，且扩展名 .evtx
    if (has_dir_segment(win, "windows\\system32\\winevt\\logs", '\\') &&
        ends_with(win, ".evtx")) {
        return true;
    }
    // POSIX 审计日志：必须是根目录 /var/log/，不接受 /home/u/var/log/
    if (p.compare(0, 9, "/var/log/") == 0 && ends_with(p, ".log")) {
        return true;
    }
    return false;
}

bool is_log_delete(const Event& e) {
    if (e.kind != EventKind::kFileDelete) return false;
    if (is_recovery_destruction(e)) return false;   // 卷影删除已是 impact，不重复算弱信号
    return is_log_path(e.object);
}

bool is_recovery_destruction(const Event& e) {
    const std::string obj = lower(e.object);
    const std::string detail = lower(e.detail);

    // ---- 1) 路径形态：必须是真正的恢复点位置，不接受裸 "shadow"/"backup" ----
    //   (a) 卷影副本存储目录
    if (contains(obj, "system volume information")) return true;
    //   (b) 卷影副本设备路径
    //       \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyNN
    if (contains(obj, "harddiskvolumeshadowcopy")) return true;
    //   (c) wmic/vssadmin 常操作的 volume shadow copy 命名对象
    if (contains(obj, "device\\harddiskvolume") && contains(obj, "shadowcopy")) return true;

    // ---- 2) 命令行形态：多 token 同时出现才判（避免单元 token 误伤）----
    if (!detail.empty()) {
        // vssadmin delete shadows /all /quiet
        if (contains(detail, "vssadmin") && contains(detail, "delete") &&
            (contains(detail, "shadows") || contains(detail, "shadow"))) {
            return true;
        }
        // wmic shadowcopy delete
        if (contains(detail, "wmic") && contains(detail, "shadowcopy") &&
            contains(detail, "delete")) {
            return true;
        }
        // diskshadow 脚本式删除
        if (contains(detail, "diskshadow") && contains(detail, "delete") &&
            contains(detail, "shadows")) {
            return true;
        }
        // bcdedit 删除/篡改恢复项：bcdedit + (recovery | deletevalue | /delete)
        if (contains(detail, "bcdedit") &&
            (contains(detail, "recovery") || contains(detail, "deletevalue") ||
             contains(detail, "/delete"))) {
            return true;
        }
    }

    return false;
}

}  // namespace c2h6o
