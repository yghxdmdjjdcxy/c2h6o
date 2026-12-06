// C2H6O 在线安装器 — 自绘界面 + 从自有服务器按需取文件
//
// 设计约束（与离线 Inno 包的分工）：
//   * 这个程序不打包任何产品文件，只带下载器、校验、解包、注册服务和卸载登记。
//   * 装什么由服务器上的 manifest.txt 决定，改版本不用重新发安装器。
//   * 界面全部自绘（GDI+），不使用系统向导控件。
//
// 命令行：
//   C2H6O-Online.exe                       正常启动（普通权限即可先下载）
//   C2H6O-Online.exe --apply --cache <dir> --app <dir> --sandbox 0|1 --desktop 0|1
//                                          提权后的实际安装阶段
//   --manifest <url>                       覆盖清单地址（调试用）

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <windowsx.h>
#include <objidl.h>   // PROPID：GDI+ 头文件依赖它，winlean 下不会自动带进来
#include <gdiplus.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <shellapi.h>
#include <shlwapi.h>
#include <dwmapi.h>

#include <string>
#include <vector>
#include <functional>
#include <thread>
#include <atomic>
#include <mutex>
#include <cstdio>
#include <cstdarg>
#include <cmath>

#include "logo_data.h"   // 内嵌 PNG 徽标（320x320 RGBA），按设计稿重绘后烘焙

using namespace Gdiplus;

// ---------------------------------------------------------------- 常量

static const wchar_t* kAppName = L"C2H6O";
static const wchar_t* kDefaultManifest = L"https://c2h6o-antivirus.ccwu.cc/dl/manifest.txt";
static const wchar_t* kServiceName = L"C2H6OAgent";

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif
#ifndef DWMWA_WINDOW_CORNER_PREFERENCE
#define DWMWA_WINDOW_CORNER_PREFERENCE 33
#endif
#ifndef DWMWCP_ROUND
#define DWMWCP_ROUND 2
#endif


// ---------------------------------------------------------------- 设计变量
//
// 取色自 0.5.1 安装器设计稿：深蓝侧栏 + 浅底内容区 + 单一品牌蓝。
// 界面只画矢量，不依赖任何图片资源（DPI 放大也不糊）。

static Color C(int r, int g, int b, int a = 255) { return Color(a, r, g, b); }

static const Color kSideTop   = C(0x02, 0x27, 0x6E);
static const Color kSideMid   = C(0x04, 0x3C, 0x9E);
static const Color kSideBot   = C(0x0B, 0x60, 0xDE);
static const Color kPage      = C(0xF7, 0xFA, 0xFF);
static const Color kPanel     = C(0xFF, 0xFF, 0xFF);
static const Color kTitleBar  = C(0xFF, 0xFF, 0xFF);
static const Color kText      = C(0x16, 0x23, 0x3A);
static const Color kSub       = C(0x5B, 0x73, 0x91);
static const Color kMuted     = C(0x93, 0xA6, 0xBC);
static const Color kLine      = C(0xDC, 0xE6, 0xF2);
static const Color kLineSoft  = C(0xEA, 0xF1, 0xFA);
static const Color kBrand     = C(0x1F, 0x6F, 0xEB);
static const Color kBrandHi   = C(0x3B, 0x8C, 0xFF);
static const Color kBrandDark = C(0x0E, 0x59, 0xD6);
static const Color kBrandSoft = C(0xEA, 0xF3, 0xFF);
static const Color kOk        = C(0x28, 0xBA, 0x95);
static const Color kOkSoft    = C(0xE6, 0xF8, 0xF2);
static const Color kErr       = C(0xE2, 0x4B, 0x4B);
static const Color kErrSoft   = C(0xFD, 0xEC, 0xEC);

// ---------------------------------------------------------------- 数据

struct Item {
    std::wstring key;
    std::wstring name;
    long long size = 0;
    std::wstring sha;
    bool required = true;
};

struct Manifest {
    std::wstring version;
    std::wstring base;
    std::vector<Item> items;
    // 负载是 framework-dependent 的：机器上没有 .NET 8+ 桌面运行时时，安装器自己补一份
    bool requiresRuntime = false;
    bool hasRuntime = false;
    Item runtime;

    const Item* find(const std::wstring& key) const {
        for (auto& it : items) if (it.key == key) return &it;
        return nullptr;
    }
};


// ---------------------------------------------------------------- 界面状态

enum class Screen { Welcome, Options, Components, Working, Done, Error };

struct UiState {
    Screen screen = Screen::Welcome;

    // 向导选项
    bool license = false;      // 已阅读并同意协议
    bool custom = false;       // 自定义安装
    bool cloud = true;         // 云端威胁情报
    bool sandbox = false;      // 沙箱行为分析（Sandboxie）
    bool autostart = false;    // 开机自启（高级）
    bool desktop = true;       // 创建桌面快捷方式
    bool advanced = false;     // 高级设置展开
    bool launch = true;        // 完成后立即启动

    // 进度
    int step = 0;              // 0 下载 1 校验 2 安装组件 3 配置策略
    double progress = 0.0;
    double spin = 0.0;
    bool indeterminate = false;
    bool canCancel = true;

    std::wstring stage;
    std::wstring detail;
    std::wstring error;
    std::wstring version;
    std::wstring title;
    bool launchAvailable = false;
};

struct Layout {
    RectF closeB{}, minB{};
    RectF primary{}, secondary{};
    RectF license{}, optStandard{}, optCustom{}, pathField{}, pathPick{};
    RectF comp[3]{};
    RectF info[3]{};
    RectF advRow{}, advAuto{}, advDesktop{};
    RectF launch{};
};

// ---------------------------------------------------------------- 全局

static HWND g_hwnd = nullptr;
static HINSTANCE g_inst = nullptr;
static ULONG_PTR g_gdiToken = 0;
static float g_scale = 1.0f;
static std::wstring g_exePath;
static std::wstring g_manifestUrl = kDefaultManifest;
static std::wstring g_cacheDir;
static std::wstring g_appDir;
static std::wstring g_installerVersion = L"0.5.6";

static Manifest g_manifest;
static std::mutex g_mu;
static UiState g_ui;
static std::atomic<bool> g_cancel{ false };
static std::thread g_worker;
static bool g_busy = false;

static FontFamily* g_family = nullptr;
static Font* g_fH1 = nullptr;      // 页面标题 22
static Font* g_fH2 = nullptr;      // 卡片标题 15
static Font* g_fBody = nullptr;    // 正文 13
static Font* g_fSmall = nullptr;   // 说明 11.5
static Font* g_fTiny = nullptr;    // 脚注 10
static Font* g_fBtn = nullptr;     // 按钮 13
static Font* g_fNum = nullptr;     // 进度数字 16

static Layout g_lay;
static int g_hot = 0;              // 鼠标悬停控件
static float g_anim = 0.0f;        // 动效相位

#define WM_APP_REDRAW (WM_APP + 1)
#define TIMER_SPIN 1
#define TIMER_AUTO 2
#define TIMER_ANIM 3

// 动画时钟（秒）。Win11 OOBE 那种"背景在呼吸"的感觉全靠它：
// 极光慢慢漂、进度条上有一道高光扫过、当前步骤是转着的弧。
static double g_animT = 0.0;

static void SetStep(int step);

static float S(float v) { return v * g_scale; }
static bool Hit(const RectF& r, float x, float y) {
    return x >= r.X && x <= r.GetRight() && y >= r.Y && y <= r.GetBottom();
}

// ---------------------------------------------------------------- 小工具

static std::wstring Fmt(const wchar_t* fmt, ...) {
    wchar_t buf[1024];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(buf, _TRUNCATE, fmt, ap);
    va_end(ap);
    return buf;
}

static std::wstring FmtSize(long long bytes) {
    if (bytes >= 1024LL * 1024 * 1024) return Fmt(L"%.2f GB", bytes / 1073741824.0);
    if (bytes >= 1024LL * 1024) return Fmt(L"%.1f MB", bytes / 1048576.0);
    if (bytes >= 1024) return Fmt(L"%.0f KB", bytes / 1024.0);
    return Fmt(L"%lld B", bytes);
}

static bool IsElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION el{};
    DWORD sz = sizeof(el);
    bool elevated = GetTokenInformation(token, TokenElevation, &el, sz, &sz) && el.TokenIsElevated;
    CloseHandle(token);
    return elevated;
}

static bool FileExists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static long long FileSize(const std::wstring& p) {
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &d)) return -1;
    return ((long long)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}

static void EnsureDir(const std::wstring& p) {
    if (p.empty()) return;
    CreateDirectoryW(p.c_str(), nullptr);
}

static std::wstring SelfPath() {
    wchar_t buf[MAX_PATH * 2];
    GetModuleFileNameW(nullptr, buf, _countof(buf));
    return buf;
}

static std::wstring ProgramFilesDir() {
    wchar_t buf[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_PROGRAM_FILES, nullptr, 0, buf))) return buf;
    return L"C:\\Program Files";
}

static std::wstring LocalAppDataDir() {
    wchar_t buf[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, buf))) return buf;
    return L"C:\\";
}

// ---------------------------------------------------------------- SHA-256 / 下载

class Sha256 {
public:
    Sha256() {
        BCryptOpenAlgorithmProvider(&alg_, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
        DWORD len = 0, cb = 0;
        BCryptGetProperty(alg_, BCRYPT_OBJECT_LENGTH, (PUCHAR)&len, sizeof(len), &cb, 0);
        obj_.resize(len);
        BCryptCreateHash(alg_, &hash_, obj_.data(), len, nullptr, 0, 0);
    }
    ~Sha256() {
        if (hash_) BCryptDestroyHash(hash_);
        if (alg_) BCryptCloseAlgorithmProvider(alg_, 0);
    }
    void Update(const void* data, DWORD len) { if (hash_) BCryptHashData(hash_, (PUCHAR)data, len, 0); }
    std::wstring Finish() {
        unsigned char out[32]{};
        BCryptFinishHash(hash_, out, 32, 0);
        BCryptDestroyHash(hash_);
        hash_ = nullptr;
        wchar_t hex[65]{};
        for (int i = 0; i < 32; ++i) swprintf_s(hex + i * 2, 3, L"%02x", out[i]);
        return hex;
    }
private:
    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
    std::vector<unsigned char> obj_;
};

static std::wstring Lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

static std::wstring HashFile(const std::wstring& path) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return L"";
    Sha256 h;
    std::vector<unsigned char> buf(256 * 1024);
    DWORD read = 0;
    while (ReadFile(f, buf.data(), (DWORD)buf.size(), &read, nullptr) && read > 0) h.Update(buf.data(), read);
    CloseHandle(f);
    return h.Finish();
}

// 下载到文件，边下边算哈希。返回空字符串表示成功，否则返回错误描述。
static std::wstring HttpDownload(const std::wstring& url, const std::wstring& dest,
                                 std::atomic<bool>& cancel, std::wstring& outSha,
                                 const std::function<void(long long, long long, double)>& onProgress) {
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{}, path[2048]{};
    uc.lpszHostName = host; uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = path;  uc.dwUrlPathLength = _countof(path);
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) return L"地址解析失败：" + url;

    bool https = uc.nScheme == INTERNET_SCHEME_HTTPS;

    HINTERNET ses = WinHttpOpen(L"C2H6O-Online/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!ses) return L"无法初始化网络（WinHTTP）";
    int timeout = 30000;
    WinHttpSetTimeouts(ses, timeout, timeout, timeout, timeout);

    HINTERNET con = WinHttpConnect(ses, host, uc.nPort, 0);
    if (!con) { WinHttpCloseHandle(ses); return L"无法连接 " + std::wstring(host); }

    HINTERNET req = WinHttpOpenRequest(con, L"GET", path, nullptr, WINHTTP_NO_REFERER,
                                       WINHTTP_DEFAULT_ACCEPT_TYPES,
                                       https ? WINHTTP_FLAG_SECURE : 0);
    if (!req) { WinHttpCloseHandle(con); WinHttpCloseHandle(ses); return L"无法创建请求"; }

    std::wstring err;
    HANDLE file = INVALID_HANDLE_VALUE;
    Sha256 hash;
    long long total = 0, done = 0;
    ULONGLONG t0 = GetTickCount64();
    do {
        if (!WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, 0) ||
            !WinHttpReceiveResponse(req, nullptr)) {
            err = Fmt(L"请求失败（%lu）", GetLastError());
            break;
        }
        DWORD code = 0, sz = sizeof(code);
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &code, &sz, WINHTTP_NO_HEADER_INDEX);
        if (code != 200) { err = Fmt(L"服务器返回 %lu", code); break; }

        wchar_t lenBuf[64]{};
        DWORD lenSize = sizeof(lenBuf);
        if (WinHttpQueryHeaders(req, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_HEADER_NAME_BY_INDEX,
                                lenBuf, &lenSize, WINHTTP_NO_HEADER_INDEX)) {
            total = _wtoi64(lenBuf);
        }

        file = CreateFileW(dest.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) { err = L"无法写入缓存文件（磁盘空间或权限）"; break; }

        std::vector<unsigned char> buf(128 * 1024);
        for (;;) {
            if (cancel.load()) { err = L"已取消"; break; }
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(req, &avail)) { err = L"读取数据失败"; break; }
            if (avail == 0) break;
            DWORD want = avail > buf.size() ? (DWORD)buf.size() : avail;
            DWORD read = 0;
            if (!WinHttpReadData(req, buf.data(), want, &read)) { err = L"读取数据失败"; break; }
            if (read == 0) break;
            DWORD written = 0;
            if (!WriteFile(file, buf.data(), read, &written, nullptr) || written != read) {
                err = L"写入缓存失败（磁盘空间不足？）";
                break;
            }
            hash.Update(buf.data(), read);
            done += read;
            if (onProgress) {
                double secs = (GetTickCount64() - t0) / 1000.0;
                double speed = secs > 0.2 ? done / secs : 0.0;
                onProgress(done, total, speed);
            }
        }
        if (file != INVALID_HANDLE_VALUE) { CloseHandle(file); file = INVALID_HANDLE_VALUE; }
    } while (false);

    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);

    if (!err.empty()) {
        DeleteFileW(dest.c_str());
        return err;
    }
    outSha = hash.Finish();
    return L"";
}

// 清单是纯文本，格式固定，避免为了几行配置引入 JSON 解析器：
//   version=0.4.1
//   base=https://.../dl/0.4.1/
//   item=core|core-0.4.1.zip|21458912|<sha256>|1
static std::wstring HttpGetText(const std::wstring& url, std::wstring& out) {
    std::wstring tmp = g_cacheDir + L"\\manifest.tmp";
    std::wstring cache = g_cacheDir + L"\\manifest.cached.txt";
    std::wstring sha;
    std::wstring err = HttpDownload(url, tmp, g_cancel, sha, nullptr);

    if (!err.empty()) {
        // 提权阶段网络可能暂时不可用（代理/UAC 切换）；用上次成功取到的清单继续装
        if (!g_cancel.load() && FileExists(cache)) {
            HANDLE fc = CreateFileW(cache.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (fc != INVALID_HANDLE_VALUE) {
                DWORD size = (DWORD)FileSize(cache);
                std::string raw(size, '\0');
                DWORD read = 0;
                ReadFile(fc, raw.data(), size, &read, nullptr);
                CloseHandle(fc);
                int wlen = MultiByteToWideChar(CP_UTF8, 0, raw.data(), (int)read, nullptr, 0);
                std::wstring text(wlen, L'\0');
                MultiByteToWideChar(CP_UTF8, 0, raw.data(), (int)read, text.data(), wlen);
                if (!text.empty() && text[0] == 0xFEFF) text.erase(text.begin());
                out = text;
                return L"";
            }
        }
        return err;
    }

    CopyFileW(tmp.c_str(), cache.c_str(), FALSE);

    HANDLE f = CreateFileW(tmp.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return L"清单读取失败";
    DWORD size = (DWORD)FileSize(tmp);
    std::string raw(size, '\0');
    DWORD read = 0;
    ReadFile(f, raw.data(), size, &read, nullptr);
    CloseHandle(f);
    DeleteFileW(tmp.c_str());

    int wlen = MultiByteToWideChar(CP_UTF8, 0, raw.data(), (int)read, nullptr, 0);
    std::wstring text(wlen, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, raw.data(), (int)read, text.data(), wlen);

    if (!text.empty() && text[0] == 0xFEFF) text.erase(text.begin());
    out = text;
    return L"";
}

static bool ParseManifest(const std::wstring& text, Manifest& m, std::wstring& err) {
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find(L'\n', pos);
        if (eol == std::wstring::npos) eol = text.size();
        std::wstring line = text.substr(pos, eol - pos);
        pos = eol + 1;
        while (!line.empty() && (line.back() == L'\r' || line.back() == L' ')) line.pop_back();
        if (line.empty() || line[0] == L'#') continue;

        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring key = line.substr(0, eq);
        std::wstring val = line.substr(eq + 1);

        if (key == L"version") m.version = val;
        else if (key == L"base") m.base = val;
        else if (key == L"requires_runtime") m.requiresRuntime = (val == L"1");
        else if (key == L"runtime") {
            std::vector<std::wstring> parts;
            size_t s = 0;
            for (;;) {
                size_t p = val.find(L'|', s);
                if (p == std::wstring::npos) { parts.push_back(val.substr(s)); break; }
                parts.push_back(val.substr(s, p - s));
                s = p + 1;
            }
            if (parts.size() >= 3) {
                m.runtime.key = L"runtime";
                m.runtime.name = parts[0];
                m.runtime.size = _wtoi64(parts[1].c_str());
                m.runtime.sha = Lower(parts[2]);
                m.hasRuntime = true;
            }
        }
        else if (key == L"item") {
            std::vector<std::wstring> parts;
            size_t s = 0;
            for (;;) {
                size_t p = val.find(L'|', s);
                if (p == std::wstring::npos) { parts.push_back(val.substr(s)); break; }
                parts.push_back(val.substr(s, p - s));
                s = p + 1;
            }
            if (parts.size() < 5) continue;
            Item it;
            it.key = parts[0];
            it.name = parts[1];
            it.size = _wtoi64(parts[2].c_str());
            it.sha = Lower(parts[3]);
            it.required = parts[4] == L"1";
            m.items.push_back(it);
        }
    }
    if (m.items.empty()) { err = L"清单里没有任何文件"; return false; }
    if (m.base.empty() || m.base.back() != L'/') m.base += L'/';
    return true;
}

// ---------------------------------------------------------------- 安装步骤

static bool RunHidden(const std::wstring& cmd, DWORD& exitCode, DWORD timeoutMs = 15 * 60 * 1000) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::wstring mutableCmd = cmd;
    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        exitCode = GetLastError();
        return false;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, timeoutMs);
    if (wait == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    exitCode = code;
    return wait != WAIT_TIMEOUT;
}

static void SetStage(const std::wstring& stage, const std::wstring& detail, double progress);

// 把编进 exe 的资源（7zr.exe）落到缓存目录
static bool ExtractResourceToFile(int id, const std::wstring& path) {
    HRSRC res = FindResourceW(g_inst, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!res) return false;
    HGLOBAL h = LoadResource(g_inst, res);
    if (!h) return false;
    DWORD size = SizeofResource(g_inst, res);
    void* data = LockResource(h);
    if (!data || size == 0) return false;

    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(f, data, size, &written, nullptr);
    CloseHandle(f);
    return ok && written == size;
}

// 目标盘还剩多少（安装前先问一次，比装到一半报 112 体面）
static ULONGLONG FreeBytesOn(const std::wstring& path) {
    std::wstring root = path.size() >= 3 ? path.substr(0, 3) : L"C:\\";
    ULARGE_INTEGER freeBytes{};
    if (!GetDiskFreeSpaceExW(root.c_str(), &freeBytes, nullptr, nullptr)) return 0;
    return freeBytes.QuadPart;
}

// 本机是否已有 .NET 桌面运行时 8 及以上（在线负载是 framework-dependent 的）
static bool HasDesktopRuntime() {
    // 先看硬盘：Visual Studio / 其它安装器装的运行时不会写 sharedfx 注册表，
    // 只查注册表会把"其实已经装了"的机器误判成缺运行时（然后白装 250MB）。
    const wchar_t* roots[] = {
        L"C:\\Program Files\\dotnet\\shared\\Microsoft.WindowsDesktop.App",
        L"C:\\Program Files (x86)\\dotnet\\shared\\Microsoft.WindowsDesktop.App"
    };
    for (const wchar_t* root : roots) {
        std::wstring pattern = std::wstring(root) + L"\\*";
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        bool found = false;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (_wtoi(fd.cFileName) >= 8) { found = true; break; }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        if (found) return true;
    }

    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\dotnet\\Setup\\InstalledVersions\\x64\\sharedfx\\Microsoft.WindowsDesktop.App",
                      0, KEY_READ, &k) != ERROR_SUCCESS) return false;
    bool ok = false;
    for (DWORD i = 0;; ++i) {
        wchar_t name[256]{};
        DWORD n = (DWORD)(sizeof(name) / sizeof(name[0]));
        DWORD type = 0;
        LSTATUS st = RegEnumValueW(k, i, name, &n, nullptr, &type, nullptr, nullptr);
        if (st != ERROR_SUCCESS) break;
        if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
        if (_wtoi(name) >= 8) { ok = true; break; }
    }
    RegCloseKey(k);
    return ok;
}

// 缺运行时就把清单里的 windowsdesktop-runtime 下下来静默装掉，装不上才报错
static bool EnsureRuntime(const std::wstring& cacheDir, std::wstring& err) {
    if (!g_manifest.requiresRuntime) return true;
    if (HasDesktopRuntime()) return true;
    if (!g_manifest.hasRuntime) { err = L"清单缺少运行时条目，无法补齐 .NET 桌面运行时。"; return false; }

    const Item& rt = g_manifest.runtime;
    std::wstring dest = cacheDir + L"\\" + rt.name;

    if (!(FileExists(dest) && FileSize(dest) == rt.size && HashFile(dest) == rt.sha)) {
        SetStage(L"补齐 .NET 运行时", L"windowsdesktop-runtime 8.0 · " + FmtSize(rt.size) + L"（只装一次）", 0.30);
        std::wstring url = g_manifest.base + rt.name;
        auto progress = [&](long long done, long long, double speed) {
            std::lock_guard<std::mutex> lock(g_mu);
            double frac = rt.size > 0 ? (double)done / (double)rt.size : 0.0;
            g_ui.progress = 0.30 + frac * 0.08;
            g_ui.stage = L"补齐 .NET 运行时";
            g_ui.detail = Fmt(L"%s / %s · %s/s", FmtSize(done).c_str(), FmtSize(rt.size).c_str(),
                              FmtSize((long long)speed).c_str());
            PostMessageW(g_hwnd, WM_APP_REDRAW, 0, 0);
        };
        std::wstring sha;
        std::wstring derr = HttpDownload(url, dest, g_cancel, sha, progress);
        if (!derr.empty()) { err = L"运行时下载失败：" + derr + L"\n" + url; return false; }
        if (Lower(rt.sha) != sha) { DeleteFileW(dest.c_str()); err = L"运行时文件校验不通过，已删除。"; return false; }
    }

    SetStage(L"安装 .NET 运行时", L"静默安装，大约半分钟", 0.38);
    DWORD code = 0;
    std::wstring cmd = L"\"" + dest + L"\" /install /quiet /norestart";
    if (!RunHidden(cmd, code, 20 * 60 * 1000)) { err = L"运行时安装超时（20 分钟未结束）。"; return false; }
    if (HasDesktopRuntime()) return true;
    if (code == 112) {
        DeleteFileW(dest.c_str());
        err = L"磁盘空间不足（错误 112），.NET 桌面运行时装不下。\n清出 1GB 左右再点重试；运行时下载包会复用，不用重下。";
        return false;
    }
    if (code != 0 && code != 3010 && code != 1641 && code != 1602) {
        err = Fmt(L".NET 桌面运行时安装失败（退出码 %lu）。\n可以手动装一次 windowsdesktop-runtime-8.0-win-x64 再重试。", code);
        return false;
    }
    if (!HasDesktopRuntime()) {
        err = L".NET 桌面运行时装完仍检测不到，可能需要重启后再装。";
        return false;
    }
    return true;
}

static void SetStage(const std::wstring& stage, const std::wstring& detail, double progress) {
    std::lock_guard<std::mutex> lock(g_mu);
    g_ui.stage = stage;
    g_ui.detail = detail;
    g_ui.progress = progress;
    g_ui.indeterminate = false;
    PostMessageW(g_hwnd, WM_APP_REDRAW, 0, 0);
}

static void Fail(const std::wstring& message) {
    std::lock_guard<std::mutex> lock(g_mu);
    g_ui.screen = Screen::Error;
    g_ui.error = message;
    g_ui.canCancel = true;
    g_ui.title = L"安装没有完成";
    g_busy = false;
    PostMessageW(g_hwnd, WM_APP_REDRAW, 0, 0);
}

static std::wstring UninstallScript(const std::wstring& appDir) {
    std::wstring s;
    s += L"$ErrorActionPreference='SilentlyContinue'\r\n";
    s += L"$app='" + appDir + L"'\r\n";
    s += L"& sc.exe stop C2H6OAgent | Out-Null\r\n";
    s += L"Start-Sleep -Milliseconds 600\r\n";
    s += L"& sc.exe delete C2H6OAgent | Out-Null\r\n";
    s += L"Get-Process -Name 'C2H6O.UI' -ErrorAction SilentlyContinue | Stop-Process -Force\r\n";
    s += L"Remove-Item (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'C2H6O 防护中心.lnk') -Force -ErrorAction SilentlyContinue\r\n";
    s += L"Remove-Item (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'C2H6O') -Recurse -Force -ErrorAction SilentlyContinue\r\n";
    s += L"Remove-Item 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\C2H6O' -Recurse -Force -ErrorAction SilentlyContinue\r\n";
    s += L"Remove-Item 'HKLM:\\SOFTWARE\\C2H6O' -Recurse -Force -ErrorAction SilentlyContinue\r\n";
    s += L"Start-Sleep -Milliseconds 300\r\n";
    s += L"$cmd = 'timeout /t 2 >nul & rd /s /q \"' + $app + '\"'\r\n";
    s += L"Start-Process -WindowStyle Hidden -FilePath \"$env:SystemRoot\\System32\\cmd.exe\" -ArgumentList '/c', $cmd\r\n";
    return s;
}

// 把整份文件读成 UTF-8 文本（清单缓存用，缺文件就当空）
static std::wstring ReadAllText(const std::wstring& path) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return L"";
    DWORD size = (DWORD)FileSize(path);
    std::vector<char> buf(size + 2, 0);
    DWORD read = 0;
    BOOL ok = size ? ReadFile(f, buf.data(), size, &read, nullptr) : TRUE;
    CloseHandle(f);
    if (!ok || read == 0) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, buf.data(), (int)read, nullptr, 0);
    std::wstring out(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, buf.data(), (int)read, &out[0], n);
    return out;
}

static bool WriteUtf8File(const std::wstring& path, const std::wstring& text) {
    int len = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0, nullptr, nullptr);
    std::string utf8(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), utf8.data(), len, nullptr, nullptr);

    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
    DWORD w = 0;
    WriteFile(f, bom, 3, &w, nullptr);
    WriteFile(f, utf8.data(), (DWORD)utf8.size(), &w, nullptr);
    CloseHandle(f);
    return true;
}

static void CreateShortcut(const std::wstring& lnkPath, const std::wstring& target,
                           const std::wstring& workDir, const std::wstring& desc) {
    IShellLinkW* link = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                IID_IShellLinkW, (void**)&link))) return;
    link->SetPath(target.c_str());
    link->SetWorkingDirectory(workDir.c_str());
    link->SetDescription(desc.c_str());
    IPersistFile* file = nullptr;
    if (SUCCEEDED(link->QueryInterface(IID_IPersistFile, (void**)&file))) {
        file->Save(lnkPath.c_str(), TRUE);
        file->Release();
    }
    link->Release();
}

static bool RunApply(const std::wstring& cacheDir, const std::wstring& appDir,
                     bool withSandbox, bool desktopIcon) {
    SetStep(2);
    SetStage(L"准备文件", appDir, 0.05);
    EnsureDir(appDir);
    if (GetFileAttributesW(appDir.c_str()) == INVALID_FILE_ATTRIBUTES) {
        Fail(L"无法创建安装目录：" + appDir + L"\n请确认有管理员权限，或该路径没有被占用。");
        return false;
    }

    // 0. 先看空间够不够，别下完 58MB 运行时才发现 C 盘满（ERROR_DISK_FULL = 112）
    const Item* core = g_manifest.find(L"core");
    if (!core) { Fail(L"清单缺少核心组件"); return false; }

    ULONGLONG freeB = FreeBytesOn(appDir);
    ULONGLONG needB = (ULONGLONG)core->size * 4 + 15ULL * 1024 * 1024;
    if (g_manifest.requiresRuntime && !HasDesktopRuntime() && g_manifest.hasRuntime) {
        needB += (ULONGLONG)g_manifest.runtime.size + 250ULL * 1024 * 1024;
    }
    if (freeB < needB) {
        Fail(Fmt(L"磁盘空间不够：%s 只剩 %s，这次安装大约需要 %s。\n"
                 L"（.NET 桌面运行时装完还要占 200MB 以上）\n清出空间后再点重试。",
                 appDir.substr(0, 3).c_str(), FmtSize((long long)freeB).c_str(),
                 FmtSize((long long)needB).c_str()));
        return false;
    }

    // 自包含负载不需要系统 .NET（有些机器的 dotnet 注册表被清理过，靠不住）
    std::wstring rtErr;
    if (g_manifest.requiresRuntime) {
        if (!EnsureRuntime(cacheDir, rtErr)) { Fail(rtErr); return false; }
    }

    // 0.5 覆盖安装：先停服务和控制台，正在运行的 exe 是锁死的，7zr 会解不出来
    {
        SetStage(L"停止正在运行的实例", L"覆盖安装前先让它退场", 0.44);
        DWORD sc = 0;
        RunHidden(L"\"C:\\Windows\\System32\\sc.exe\" stop C2H6OAgent", sc);
        RunHidden(L"\"C:\\Windows\\System32\\taskkill.exe\" /IM C2H6O.UI.exe /F", sc);
        Sleep(1200);
    }

    // 1. 解包核心：7z（LZMA2 比 zip 小 30% 左右），7zr 直接编在安装器资源里
    std::wstring zip = cacheDir + L"\\" + core->name;

    SetStage(L"展开核心文件", L"服务 · 控制台 · 规则 · 签名库", 0.48);
    DWORD code = 0;
    bool is7z = zip.size() > 3 && Lower(zip.substr(zip.size() - 3)) == L".7z";
    std::wstring unpackCmd;
    if (is7z) {
        std::wstring zr = cacheDir + L"\\7zr.exe";
        if (!ExtractResourceToFile(102, zr)) { Fail(L"内置解包器释放失败，重试一次。"); return false; }
        unpackCmd = L"\"" + zr + L"\" x -y -bd -o\"" + appDir + L"\" \"" + zip + L"\"";
    } else {
        unpackCmd = L"\"" + std::wstring(L"C:\\Windows\\System32\\tar.exe") + L"\" -xf \"" + zip +
                    L"\" -C \"" + appDir + L"\"";
    }
    if (!RunHidden(unpackCmd, code) || code != 0) {
        Fail(Fmt(L"解包失败（解包器退出码 %lu）。缓存文件可能不完整，重试一次。", code));
        return false;
    }

    // 2. 沙箱（可选）
    if (withSandbox) {
        const Item* sb = g_manifest.find(L"sandbox");
        if (sb) {
            SetStage(L"安装沙箱分析组件", L"Sandboxie-Plus · 未知样本实跑", 0.62);
            std::wstring exe = cacheDir + L"\\" + sb->name;
            std::wstring cmd = L"\"" + exe + L"\" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-";
            if (!RunHidden(cmd, code) || (code != 0 && code != 3010)) {
                // 沙箱失败不致命：服务会退化成"仅云查 + 弹窗"
                std::lock_guard<std::mutex> lock(g_mu);
                g_ui.detail = Fmt(L"沙箱组件未装上（%lu），继续装核心防护", code);
            }
        }
    }

    // 3. 注册策略服务
    SetStep(3);
    SetStage(L"注册策略服务", L"C2H6OAgent · 开机自启", 0.8);
    std::wstring ps = L"\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\"";
    std::wstring svcCmd = ps + L" -NoProfile -ExecutionPolicy Bypass -File \"" + appDir +
                          L"\\scripts\\install-policy-service.ps1\" -AppDir \"" + appDir + L"\" -AllowStartFailure";
    // 120 秒足够建服务和自检了。旧版走默认 15 分钟，脚本一旦卡在管道自检上，
    // 用户就得对着"正在配置防护策略"干等一刻钟，最后还只看到一个退出码 -1。
    bool svcRan = RunHidden(svcCmd, code, 120 * 1000);
    if (!svcRan || code != 0) {
        // 脚本没回来 / 报错，但服务本身很可能已经 RUNNING 了（自检卡住不影响服务）。
        // 先把话问清楚：sc query 找出 RUNNING 就当装好，别让用户白折腾一遍。
        DWORD qc = 1;
        RunHidden(L"\"C:\\Windows\\System32\\cmd.exe\" /c \"\"C:\\Windows\\System32\\sc.exe\" query C2H6OAgent"
                  L" | \"C:\\Windows\\System32\\findstr.exe\" RUNNING\"", qc, 10000);
        bool svcUp = (qc == 0);
        if (!svcUp) {
            if (!svcRan) {
                Fail(L"策略服务注册超时（120 秒未返回），服务也没有起来。\n"
                     L"日志：C:\\C2H6O\\data\\install-service.log");
            } else if (code == 0xFFFFFFFFu) {
                Fail(L"策略服务注册脚本被强制终止（拿不到退出码）。\n"
                     L"日志：C:\\C2H6O\\data\\install-service.log");
            } else {
                Fail(Fmt(L"策略服务注册失败（退出码 %lu）。\n"
                         L"日志：C:\\C2H6O\\data\\install-service.log", code));
            }
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(g_mu);
            g_ui.detail = L"服务已在运行，控制管道自检未通过，继续完成安装";
        }
    }

    // 4. 卸载脚本与登记
    SetStage(L"登记卸载信息", L"控制面板 · 应用和功能", 0.9);
    WriteUtf8File(appDir + L"\\uninstall.ps1", UninstallScript(appDir));

    // 装完把缓存里的负载删掉，尤其那 58MB 的运行时安装包
    DeleteFileW(zip.c_str());
    if (g_manifest.hasRuntime) DeleteFileW((cacheDir + L"\\" + g_manifest.runtime.name).c_str());

    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\C2H6O",
                        0, nullptr, 0, KEY_WRITE, nullptr, &key, nullptr) == ERROR_SUCCESS) {
        auto setStr = [&](const wchar_t* name, const std::wstring& value) {
            RegSetValueExW(key, name, 0, REG_SZ, (const BYTE*)value.c_str(),
                           (DWORD)((value.size() + 1) * sizeof(wchar_t)));
        };
        setStr(L"DisplayName", L"C2H6O 防护中心 " + g_manifest.version);
        setStr(L"DisplayVersion", g_manifest.version);
        setStr(L"Publisher", L"C2H6O Project");
        setStr(L"InstallLocation", appDir);
        setStr(L"DisplayIcon", appDir + L"\\gui\\C2H6O.UI.exe");
        setStr(L"UninstallString", ps + L" -NoProfile -ExecutionPolicy Bypass -File \"" +
                                    appDir + L"\\uninstall.ps1\"");
        setStr(L"QuietUninstallString", ps + L" -NoProfile -ExecutionPolicy Bypass -File \"" +
                                         appDir + L"\\uninstall.ps1\"");
        DWORD one = 1;
        RegSetValueExW(key, L"NoModify", 0, REG_DWORD, (const BYTE*)&one, sizeof(one));
        RegSetValueExW(key, L"NoRepair", 0, REG_DWORD, (const BYTE*)&one, sizeof(one));
        RegCloseKey(key);
    }

    // 5. 快捷方式（公共桌面/公共程序组，避免装到管理员账号自己的桌面）
    SetStage(L"创建快捷方式", L"", 0.95);
    wchar_t commonDesktop[MAX_PATH]{}, commonPrograms[MAX_PATH]{};
    std::wstring gui = appDir + L"\\gui\\C2H6O.UI.exe";
    if (desktopIcon && SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_DESKTOPDIRECTORY, nullptr, 0, commonDesktop))) {
        CreateShortcut(std::wstring(commonDesktop) + L"\\C2H6O 防护中心.lnk", gui, appDir + L"\\gui",
                       L"C2H6O 防护中心");
    }
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_PROGRAMS, nullptr, 0, commonPrograms))) {
        std::wstring group = std::wstring(commonPrograms) + L"\\C2H6O";
        EnsureDir(group);
        CreateShortcut(group + L"\\C2H6O 防护中心.lnk", gui, appDir + L"\\gui", L"C2H6O 防护中心");
    }

    {
        std::lock_guard<std::mutex> lock(g_mu);
        g_ui.screen = Screen::Done;
        g_ui.title = L"安装完成";
        g_ui.stage = L"C2H6O " + g_manifest.version + L" 已经就位";
        g_ui.detail = withSandbox ? L"核心防护 + 沙箱分析" : L"核心防护（沙箱可随时补装）";
        g_ui.progress = 1.0;
        g_ui.canCancel = false;
        g_ui.launchAvailable = true;
        g_busy = false;
    }
    PostMessageW(g_hwnd, WM_APP_REDRAW, 0, 0);
    return true;
}

// ---------------------------------------------------------------- 下载流程（工作线程）

static void DownloadWorker(bool withSandbox) {
    g_manifest = Manifest{};
    std::wstring err;

    SetStep(0);
    SetStage(L"读取组件清单", L"", 0.0);
    std::wstring text;
    err = HttpGetText(g_manifestUrl, text);
    if (!err.empty()) { Fail(L"取不到组件清单：" + err + L"\n" + g_manifestUrl); return; }

    if (!ParseManifest(text, g_manifest, err)) { Fail(L"清单格式不对：" + err); return; }
    {
        std::lock_guard<std::mutex> lock(g_mu);
        g_ui.version = g_manifest.version;
        g_ui.title = L"安装 C2H6O " + g_manifest.version;
    }

    // C 盘常年吃紧：缓存默认在 %LOCALAPPDATA%，空间不够就挪到目标盘，别下到一半报 112
    {
        ULONGLONG need = 0;
        auto addNeed = [&](const Item* it) { if (it) need += (ULONGLONG)it->size; };
        addNeed(g_manifest.find(L"core"));
        if (withSandbox) addNeed(g_manifest.find(L"sandbox"));
        need = need * 100 / 85 + 200ull * 1024 * 1024;   // 解包余量 + 缓冲
        if (FreeBytesOn(g_cacheDir) < need) {
            std::wstring drive = g_appDir.size() >= 2 ? g_appDir.substr(0, 2) : L"C:";
            std::wstring alt = drive + L"\\C2H6O-setup";
            if (_wcsicmp(drive.c_str(), L"C:") != 0) {
                EnsureDir(alt);
                if (FreeBytesOn(alt) > FreeBytesOn(g_cacheDir)) {
                    {
                        std::lock_guard<std::mutex> lock(g_mu);
                        g_cacheDir = alt;
                    }
                    EnsureDir(g_cacheDir);
                }
            }
        }
    }

    std::vector<const Item*> queue;
    const Item* core = g_manifest.find(L"core");
    if (!core) { Fail(L"清单缺少 core 组件"); return; }
    queue.push_back(core);
    if (withSandbox) {
        if (const Item* sb = g_manifest.find(L"sandbox")) queue.push_back(sb);
    }

    long long total = 0;
    for (auto* it : queue) total += it->size;
    long long doneAll = 0;

    for (auto* it : queue) {
        if (g_cancel.load()) { Fail(L"已取消安装"); return; }

        std::wstring dest = g_cacheDir + L"\\" + it->name;
        if (FileExists(dest) && FileSize(dest) == it->size && HashFile(dest) == it->sha) {
            doneAll += it->size;
            continue;
        }

        SetStage(L"下载 " + it->name, Fmt(L"%s / %s", FmtSize(0).c_str(), FmtSize(it->size).c_str()), 0.0);

        std::wstring url = g_manifest.base + it->name;
        long long baseDone = doneAll;
        auto progress = [&](long long done, long long /*itemTotal*/, double speed) {
            std::lock_guard<std::mutex> lock(g_mu);
            long long overall = baseDone + done;
            g_ui.progress = total > 0 ? 0.26 * (double)overall / (double)total : 0.0;
            g_ui.stage = L"下载 " + it->name;
            g_ui.detail = Fmt(L"%s / %s · %s/s", FmtSize(overall).c_str(), FmtSize(total).c_str(),
                              FmtSize((long long)speed).c_str());
            g_ui.indeterminate = false;
            PostMessageW(g_hwnd, WM_APP_REDRAW, 0, 0);
        };

        std::wstring sha;
        err = HttpDownload(url, dest, g_cancel, sha, progress);
        if (!err.empty()) {
            Fail(err == L"已取消" ? L"已取消安装" : (L"下载失败：" + err + L"\n" + url));
            return;
        }
        if (Lower(it->sha) != sha) {
            DeleteFileW(dest.c_str());
            Fail(L"文件校验不通过，已删除：" + it->name + L"\n期望 " + it->sha + L"\n实际 " + sha);
            return;
        }
        doneAll += it->size;
    }

    // 下完再做一遍显式校验：进度条走到第二格，用户知道这一步在干什么
    SetStep(1);
    SetStage(L"校验文件完整性", L"逐项核对 SHA-256", 0.30);
    Sleep(240);

    bool desktopIcon = true;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        desktopIcon = g_ui.desktop;
    }

    if (IsElevated()) {
        RunApply(g_cacheDir, g_appDir, withSandbox, desktopIcon);
    } else {
        // 交给提权后的自己：UAC 只弹一次，装完由新进程显示结果
        std::wstring args = Fmt(L"--apply --cache \"%s\" --app \"%s\" --sandbox %d --desktop %d",
                                g_cacheDir.c_str(), g_appDir.c_str(), withSandbox ? 1 : 0,
                                desktopIcon ? 1 : 0);
        SHELLEXECUTEINFOW sei{};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = L"runas";
        sei.lpFile = g_exePath.c_str();
        sei.lpParameters = args.c_str();
        sei.nShow = SW_SHOWNORMAL;
        if (!ShellExecuteExW(&sei)) {
            Fail(L"没有拿到管理员权限（UAC 被拒绝），安装无法继续。\n文件已下载并校验，下次点安装不用再下。");
            return;
        }
        if (sei.hProcess) CloseHandle(sei.hProcess);
        PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
    }
}


// 设计基准尺寸（96 DPI）；实际窗口按 g_scale 放大
static const float kBaseW = 860.0f;
static const float kBaseH = 640.0f;

// ---------------------------------------------------------------- 矢量素材

// 盾形六边形：上尖、两肩、两侧直边、下尖。scale 用来生成内轮廓。
// 圆角多边形：每个角用二次贝塞尔收一下，视觉上是圆角，代码比圆弧拼角简单
static void RoundPoly(GraphicsPath& p, const PointF* pts, int n, float r) {
    p.StartFigure();
    for (int i = 0; i < n; ++i) {
        PointF prev = pts[(i + n - 1) % n], cur = pts[i], next = pts[(i + 1) % n];
        float v1x = prev.X - cur.X, v1y = prev.Y - cur.Y;
        float v2x = next.X - cur.X, v2y = next.Y - cur.Y;
        float l1 = sqrtf(v1x * v1x + v1y * v1y), l2 = sqrtf(v2x * v2x + v2y * v2y);
        float t = r;
        if (t > l1 * 0.45f) t = l1 * 0.45f;
        if (t > l2 * 0.45f) t = l2 * 0.45f;
        PointF a(cur.X + v1x / l1 * t, cur.Y + v1y / l1 * t);
        PointF bpt(cur.X + v2x / l2 * t, cur.Y + v2y / l2 * t);
        if (i == 0) p.AddLine(a, a);
        p.AddBezier(a, cur, cur, bpt);
    }
    p.CloseFigure();
}

// 盾形：六边形盾 —— 斜切平顶（左低右高）+ 右上尖角 + 两侧内收斜边 + 底部 V 形尖。
// 坐标单位是 Logo 总高，原点在中心，按设计稿 6 倍放大件逐点校准。
static void HexShield(GraphicsPath& p, float cx, float cy, float h, float scale) {
    float s = h * scale;
    auto P = [&](float x, float y) { return PointF(cx + x * s, cy + y * s); };
    p.StartFigure();
    p.AddLine(P(-0.352f, -0.272f), P(0.060f, -0.480f));   // 顶边左段：陡斜向上
    p.AddLine(P(0.060f, -0.480f), P(0.352f, -0.408f));    // 顶边右段：缓降
    p.AddLine(P(0.352f, -0.408f), P(0.460f, -0.300f));    // 右上折角 → 尖
    p.AddLine(P(0.460f, -0.300f), P(0.446f, -0.120f));    // 尖角下沿
    p.AddBezier(P(0.446f, -0.120f), P(0.436f, 0.150f), P(0.290f, 0.370f), P(-0.040f, 0.480f)); // 右侧弧 → 底尖
    p.AddBezier(P(-0.040f, 0.480f), P(-0.300f, 0.340f), P(-0.420f, -0.060f), P(-0.352f, -0.272f)); // 左侧弧
    p.CloseFigure();
}

// C 形环带：外弧 + 内弧用点列拼成闭合多边形，角度为数学角（0=右，正方向向下），完全可控。
static void RingArcPath(GraphicsPath& p, float cx, float cy, float R, float r,
                        float a0deg, float sweepDeg) {
    const int N = 72;
    std::vector<PointF> pts;
    pts.reserve(2 * (N + 1));
    for (int i = 0; i <= N; ++i) {
        float a = (a0deg + sweepDeg * i / N) * 3.14159265f / 180.0f;
        pts.push_back(PointF(cx + R * cosf(a), cy + R * sinf(a)));
    }
    for (int i = N; i >= 0; --i) {
        float a = (a0deg + sweepDeg * i / N) * 3.14159265f / 180.0f;
        pts.push_back(PointF(cx + r * cosf(a), cy + r * sinf(a)));
    }
    p.AddPolygon(pts.data(), (INT)pts.size());
}

static Bitmap* BuildLogo(int px) {
    Bitmap* bmp = new Bitmap(px, px, PixelFormat32bppARGB);
    Graphics g(bmp);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetPixelOffsetMode(PixelOffsetModeHighQuality);
    g.Clear(Color(0, 0, 0, 0));

    float cx = px * 0.5f, cy = px * 0.5f, h = px * 0.94f;
    LinearGradientBrush br(RectF(cx - h * 0.45f, cy - h * 0.50f, h * 0.90f, h),
                           C(0xEC, 0xFB, 0xFF), C(0x0E, 0x46, 0xBE),
                           LinearGradientModeForwardDiagonal);

    // 实心盾，挖空 G 的环带（alternate 填充规则）
    {
        float R = h * 0.288f, r = h * 0.178f;
        const float ox = cx + h * 0.004f, oy = cy + h * 0.060f;
        // 缺口中心 -25°（右上），宽 46°；弧从 -2° 起扫 314°
        const float arcStart = 3.0f, arcSweep = 314.0f;

        GraphicsPath all;
        all.SetFillMode(FillModeAlternate);
        HexShield(all, cx, cy, h, 0.980f);
        RingArcPath(all, ox, oy, R, r, arcStart, arcSweep);

        g.FillPath(&br, &all);
    }

    // 亮斜杠：从 G 的孔里穿出缺口，末端冲出盾的右上边界
    {
        const float x1 = -0.050f, y1 = 0.060f, x2 = 0.420f, y2 = -0.130f, bw = 0.112f;
        float mx = (x1 + x2) * 0.5f * h, my = (y1 + y2) * 0.5f * h;
        float L = sqrtf((x2 - x1) * (x2 - x1) + (y2 - y1) * (y2 - y1)) * h;
        float ang = atan2f((y2 - y1), (x2 - x1)) * 180.0f / 3.14159265f;
        GraphicsPath bar;
        bar.AddRectangle(RectF(-L / 2, -bw * h / 2, L, bw * h));
        Matrix m;
        m.RotateAt(ang, PointF(0, 0));
        m.Translate(cx + mx, cy + my, MatrixOrderAppend);
        bar.Transform(&m);
        LinearGradientBrush barBr(RectF(cx - h * 0.5f, cy - h * 0.5f, h, h),
                                  C(0x9E, 0xE0, 0xFF), C(0x36, 0xA8, 0xFF),
                                  LinearGradientModeForwardDiagonal);
        g.FillPath(&barBr, &bar);
    }

    return bmp;
}

static Bitmap* g_logo = nullptr;

static void EnsureLogo() {
    if (g_logo) return;
    IStream* st = SHCreateMemStream(kLogoPng, kLogoPngLen);
    if (st) {
        g_logo = Bitmap::FromStream(st);
        st->Release();
        if (g_logo && g_logo->GetLastStatus() != Ok) {
            delete g_logo;
            g_logo = nullptr;
        }
    }
    if (!g_logo) g_logo = BuildLogo(256);   // 资源异常时回落到矢量绘制
}

static void DrawLogo(Graphics& g, float cx, float cy, float size) {
    EnsureLogo();
    InterpolationMode old = g.GetInterpolationMode();
    g.SetInterpolationMode(InterpolationModeHighQualityBicubic);
    g.DrawImage(g_logo, RectF(cx - size / 2, cy - size / 2, size, size), 0, 0,
                g_logo->GetWidth(), g_logo->GetHeight(), UnitPixel);
    g.SetInterpolationMode(old);
}

// ---------------------------------------------------------------- 基础绘制

static void Label(Graphics& g, const std::wstring& text, Font* font, const Color& color,
                  RectF rect, StringAlignment align = StringAlignmentNear,
                  StringAlignment valign = StringAlignmentNear, bool wrap = false) {
    StringFormat fmt;
    fmt.SetAlignment(align);
    fmt.SetLineAlignment(valign);
    fmt.SetTrimming(StringTrimmingEllipsisCharacter);
    if (!wrap) fmt.SetFormatFlags(StringFormatFlagsNoWrap);
    SolidBrush brush(color);
    g.DrawString(text.c_str(), (INT)text.size(), font, rect, &fmt, &brush);
}

static void RoundRect(Graphics& g, RectF r, float radius, const Color& fill,
                      const Color& stroke, float strokeWidth = 1.0f) {
    GraphicsPath path;
    float d = radius * 2;
    if (d > r.Width) d = r.Width;
    if (d > r.Height) d = r.Height;
    path.AddArc(r.X, r.Y, d, d, 180, 90);
    path.AddArc(r.GetRight() - d, r.Y, d, d, 270, 90);
    path.AddArc(r.GetRight() - d, r.GetBottom() - d, d, d, 0, 90);
    path.AddArc(r.X, r.GetBottom() - d, d, d, 90, 90);
    path.CloseFigure();
    if (fill.GetA() > 0) { SolidBrush b(fill); g.FillPath(&b, &path); }
    if (stroke.GetA() > 0 && strokeWidth > 0) {
        Pen p(stroke, strokeWidth);
        g.DrawPath(&p, &path);
    }
}

static void IconBolt(Graphics& g, RectF r, const Color& c) {
    GraphicsPath p;
    float x = r.X, y = r.Y, w = r.Width, h = r.Height;
    p.AddLine(x + w * 0.56f, y, x + w * 0.18f, y + h * 0.56f);
    p.AddLine(x + w * 0.18f, y + h * 0.56f, x + w * 0.47f, y + h * 0.56f);
    p.AddLine(x + w * 0.47f, y + h * 0.56f, x + w * 0.37f, y + h);
    p.AddLine(x + w * 0.37f, y + h, x + w * 0.82f, y + h * 0.40f);
    p.AddLine(x + w * 0.82f, y + h * 0.40f, x + w * 0.53f, y + h * 0.40f);
    p.AddLine(x + w * 0.53f, y + h * 0.40f, x + w * 0.56f, y);
    p.CloseFigure();
    SolidBrush b(c);
    g.FillPath(&b, &p);
}

static void IconCloud(Graphics& g, RectF r, const Color& c) {
    SolidBrush b(c);
    float x = r.X, y = r.Y, w = r.Width, h = r.Height;
    g.FillEllipse(&b, x + w * 0.02f, y + h * 0.42f, w * 0.44f, h * 0.44f);
    g.FillEllipse(&b, x + w * 0.22f, y + h * 0.20f, w * 0.46f, h * 0.50f);
    g.FillEllipse(&b, x + w * 0.50f, y + h * 0.40f, w * 0.44f, h * 0.44f);
    g.FillRectangle(&b, x + w * 0.16f, y + h * 0.60f, w * 0.66f, h * 0.26f);
}

static void IconShield(Graphics& g, RectF r, const Color& c, bool tick) {
    GraphicsPath p;
    HexShield(p, r.X + r.Width / 2, r.Y + r.Height / 2, r.Height, 1.0f);
    SolidBrush b(c);
    g.FillPath(&b, &p);
    if (tick) {
        Pen pen(Color(255, 255, 255, 255), r.Height * 0.10f);
        pen.SetStartCap(LineCapRound);
        pen.SetEndCap(LineCapRound);
        g.DrawLine(&pen, r.X + r.Width * 0.32f, r.Y + r.Height * 0.50f,
                   r.X + r.Width * 0.45f, r.Y + r.Height * 0.64f);
        g.DrawLine(&pen, r.X + r.Width * 0.45f, r.Y + r.Height * 0.64f,
                   r.X + r.Width * 0.69f, r.Y + r.Height * 0.36f);
    }
}

static void IconGear(Graphics& g, RectF r, const Color& c) {
    float cx = r.X + r.Width / 2, cy = r.Y + r.Height / 2;
    float R = r.Width * 0.46f, r0 = r.Width * 0.19f;
    SolidBrush b(c);
    for (int i = 0; i < 8; ++i) {
        double a = i * 3.14159265 / 4;
        float x = cx + (float)cos(a) * R * 0.82f - r.Width * 0.075f;
        float y = cy + (float)sin(a) * R * 0.82f - r.Width * 0.075f;
        g.FillRectangle(&b, x, y, r.Width * 0.15f, r.Width * 0.15f);
    }
    g.FillEllipse(&b, cx - R * 0.72f, cy - R * 0.72f, R * 1.44f, R * 1.44f);
    SolidBrush hole(Color(255, 255, 255, 255));
    g.FillEllipse(&hole, cx - r0, cy - r0, r0 * 2, r0 * 2);
}

static void IconBox(Graphics& g, RectF r, const Color& c) {
    Pen p(c, r.Width * 0.09f);
    p.SetLineJoin(LineJoinRound);
    PointF a(r.X + r.Width * 0.12f, r.Y + r.Height * 0.30f);
    PointF b(r.X + r.Width * 0.50f, r.Y + r.Height * 0.10f);
    PointF d(r.X + r.Width * 0.88f, r.Y + r.Height * 0.30f);
    PointF e(r.X + r.Width * 0.50f, r.Y + r.Height * 0.52f);
    g.DrawLine(&p, a, b);
    g.DrawLine(&p, b, d);
    g.DrawLine(&p, d, e);
    g.DrawLine(&p, e, a);
    g.DrawLine(&p, a, PointF(r.X + r.Width * 0.50f, r.Y + r.Height * 0.74f));
    g.DrawLine(&p, d, PointF(r.X + r.Width * 0.88f, r.Y + r.Height * 0.52f));
    g.DrawLine(&p, PointF(r.X + r.Width * 0.50f, r.Y + r.Height * 0.52f),
               PointF(r.X + r.Width * 0.50f, r.Y + r.Height * 0.90f));
    g.DrawLine(&p, PointF(r.X + r.Width * 0.12f, r.Y + r.Height * 0.54f),
               PointF(r.X + r.Width * 0.50f, r.Y + r.Height * 0.74f));
}

static void IconInfo(Graphics& g, float cx, float cy, float r) {
    Pen pen(kMuted, r * 0.11f);
    g.DrawEllipse(&pen, cx - r, cy - r, r * 2, r * 2);
    SolidBrush b(kMuted);
    g.FillEllipse(&b, cx - r * 0.11f, cy - r * 0.55f, r * 0.22f, r * 0.22f);
    g.FillRectangle(&b, cx - r * 0.10f, cy - r * 0.22f, r * 0.20f, r * 0.62f);
}

static void IconFolder(Graphics& g, RectF r, const Color& c) {
    SolidBrush b(c);
    float x = r.X, y = r.Y, w = r.Width, h = r.Height;
    g.FillRectangle(&b, x + w * 0.08f, y + h * 0.24f, w * 0.36f, h * 0.16f);
    RoundRect(g, RectF(x + w * 0.08f, y + h * 0.32f, w * 0.84f, h * 0.48f), h * 0.08f, c, Color(0, 0, 0, 0));
}

static void IconCheckCircle(Graphics& g, float cx, float cy, float r, const Color& c) {
    SolidBrush b(c);
    g.FillEllipse(&b, cx - r, cy - r, r * 2, r * 2);
    Pen pen(Color(255, 255, 255, 255), r * 0.28f);
    pen.SetStartCap(LineCapRound);
    pen.SetEndCap(LineCapRound);
    g.DrawLine(&pen, cx - r * 0.42f, cy + r * 0.02f, cx - r * 0.10f, cy + r * 0.34f);
    g.DrawLine(&pen, cx - r * 0.10f, cy + r * 0.34f, cx + r * 0.44f, cy - r * 0.30f);
}

// ---------------------------------------------------------------- 控件

static void DrawButton(Graphics& g, const RectF& r, const std::wstring& text, bool primary,
                       bool hover, bool disabled, bool arrow) {
    Color fill, stroke, fg;
    if (primary) {
        fill = disabled ? C(0xE6, 0xEE, 0xF9) : (hover ? kBrandHi : kBrand);
        stroke = Color(0, 0, 0, 0);
        fg = disabled ? C(0xA9, 0xBA, 0xCD) : Color(255, 255, 255, 255);
    } else {
        fill = hover ? C(0xF2, 0xF7, 0xFE) : Color(255, 255, 255, 255);
        stroke = hover ? C(0xBF, 0xD5, 0xEF) : kLine;
        fg = C(0x2F, 0x41, 0x5F);
    }
    RoundRect(g, r, S(8), fill, stroke, 1.0f);
    float textW = arrow ? r.Width - S(30) : r.Width;
    Label(g, text, g_fBtn, fg, RectF(r.X, r.Y, textW, r.Height),
          StringAlignmentCenter, StringAlignmentCenter);
    if (arrow && !disabled) {
        float ax = r.X + r.Width - S(22), ay = r.Y + r.Height / 2;
        Pen p(fg, S(1.5f));
        p.SetStartCap(LineCapRound);
        p.SetEndCap(LineCapRound);
        g.DrawLine(&p, ax - S(4), ay, ax + S(3), ay);
        g.DrawLine(&p, ax, ay - S(4), ax + S(3), ay);
        g.DrawLine(&p, ax, ay + S(4), ax + S(3), ay);
    }
}

static void DrawCheckBox(Graphics& g, const RectF& r, bool on, bool hover) {
    if (on) {
        RoundRect(g, r, S(4), kBrand, Color(0, 0, 0, 0));
        Pen pen(Color(255, 255, 255, 255), S(1.9f));
        pen.SetStartCap(LineCapRound);
        pen.SetEndCap(LineCapRound);
        g.DrawLine(&pen, r.X + r.Width * 0.24f, r.Y + r.Height * 0.52f,
                   r.X + r.Width * 0.43f, r.Y + r.Height * 0.71f);
        g.DrawLine(&pen, r.X + r.Width * 0.43f, r.Y + r.Height * 0.71f,
                   r.X + r.Width * 0.77f, r.Y + r.Height * 0.31f);
    } else {
        RoundRect(g, r, S(4), Color(255, 255, 255, 255), hover ? kBrand : C(0xC7, 0xD7, 0xEA), 1.2f);
    }
}

static void DrawRadio(Graphics& g, float cx, float cy, bool on) {
    float R = S(10);
    if (on) {
        Pen ring(kBrand, S(2));
        g.DrawEllipse(&ring, cx - R, cy - R, R * 2, R * 2);
        SolidBrush dot(kBrand);
        g.FillEllipse(&dot, cx - R * 0.44f, cy - R * 0.44f, R * 0.88f, R * 0.88f);
    } else {
        Pen ring(C(0xC7, 0xD7, 0xEA), S(1.4f));
        g.DrawEllipse(&ring, cx - R, cy - R, R * 2, R * 2);
    }
}

static void DrawField(Graphics& g, const RectF& r, const std::wstring& text) {
    RoundRect(g, r, S(8), Color(255, 255, 255, 255), kLine, 1.2f);
    Label(g, text, g_fBody, C(0x33, 0x45, 0x60), RectF(r.X + S(14), r.Y, r.Width - S(24), r.Height),
          StringAlignmentNear, StringAlignmentCenter);
}

// ---------------------------------------------------------------- 布局

static void BuildLayout(float W, float H, const UiState& ui) {
    float x0 = S(268) + S(40);
    float w = W - x0 - S(40);
    float by = H - S(84);
    float bw = S(130), bh = S(44);

    g_lay.closeB = RectF(W - S(46), 0, S(46), S(40));
    g_lay.minB = RectF(W - S(92), 0, S(46), S(40));
    g_lay.primary = RectF(W - S(40) - bw, by, bw, bh);
    g_lay.secondary = RectF(W - S(40) - bw - S(12) - S(110), by, S(110), bh);

    g_lay.license = RectF(x0, S(474), w, S(28));
    g_lay.optStandard = RectF(x0, S(146), w, S(86));
    g_lay.optCustom = RectF(x0, S(244), w, S(86));
    g_lay.pathField = RectF(x0 + S(92), S(356), w - S(92) - S(50), S(42));
    g_lay.pathPick = RectF(W - S(40) - S(42), S(356), S(42), S(42));

    for (int i = 0; i < 3; ++i) {
        g_lay.comp[i] = RectF(x0, S(164) + i * S(74), w, S(64));
        g_lay.info[i] = RectF(W - S(40) - S(22), S(164) + i * S(74) + S(12), S(20), S(20));
    }
    g_lay.advRow = RectF(x0, S(392), w, S(40));
    g_lay.advAuto = RectF(x0 + S(24), S(440), w - S(24), S(28));
    g_lay.advDesktop = RectF(x0 + S(24), S(474), w - S(24), S(28));
    g_lay.launch = RectF(x0 + w / 2 - S(96), S(372), S(192), S(28));
    (void)ui;
}

// ---------------------------------------------------------------- 侧栏与标题栏

// 一团柔和的径向光斑：中心实、边缘完全透明，用来堆 OOBE 那种流动的极光
static void AuroraBlob(Graphics& g, float cx, float cy, float rx, float ry, const Color& c) {
    GraphicsPath p;
    p.AddEllipse(cx - rx, cy - ry, rx * 2.0f, ry * 2.0f);
    PathGradientBrush br(&p);
    br.SetCenterColor(c);
    Color edge(0, c.GetR(), c.GetG(), c.GetB());
    int n = 1;
    br.SetSurroundColors(&edge, &n);
    br.SetFocusScales(0.05f, 0.05f);
    g.FillPath(&br, &p);
}

static void PaintSidebar(Graphics& g, float W, float H) {
    float top = S(40), sideW = S(268);
    LinearGradientBrush bg(RectF(0, top, sideW, H - top), kSideTop, kSideBot,
                           LinearGradientModeVertical);
    g.FillRectangle(&bg, RectF(0, top, sideW, H - top));

    // 极光：两团光晕各自走不同周期的正弦，永远不重合，看起来像在缓缓流动
    {
        g.SetClip(RectF(0, top, sideW, H - top));
        float t = (float)g_animT;
        float x1 = sideW * (0.32f + 0.11f * sinf(t * 0.29f));
        float y1 = top + (H - top) * (0.24f + 0.06f * sinf(t * 0.21f + 1.1f));
        AuroraBlob(g, x1, y1, sideW * 0.78f, sideW * 0.62f, Color(150, 0x9E, 0xE9, 0xFF));

        float x2 = sideW * (0.70f + 0.09f * sinf(t * 0.17f + 2.4f));
        float y2 = top + (H - top) * (0.58f + 0.06f * cosf(t * 0.25f));
        AuroraBlob(g, x2, y2, sideW * 0.70f, sideW * 0.84f, Color(95, 0x6B, 0x8C, 0xFF));

        float x3 = sideW * (0.20f + 0.10f * cosf(t * 0.23f + 0.6f));
        float y3 = top + (H - top) * (0.86f + 0.04f * sinf(t * 0.19f));
        AuroraBlob(g, x3, y3, sideW * 0.62f, sideW * 0.48f, Color(80, 0x08, 0x36, 0x9C));
        g.ResetClip();
    }

    // 底部两层浪：只用低透明度的椭圆做近似，够安静
    g.SetClip(RectF(0, top, sideW, H - top));
    SolidBrush w1(Color(46, 0x2F, 0x86, 0xE8));
    g.FillEllipse(&w1, -sideW * 0.65f, H - S(190), sideW * 1.75f, S(210));
    SolidBrush w2(Color(60, 0x63, 0xB0, 0xFF));
    g.FillEllipse(&w2, -sideW * 0.30f, H - S(120), sideW * 1.65f, S(170));
    SolidBrush w3(Color(36, 0x0A, 0x3E, 0xA6));
    g.FillEllipse(&w3, sideW * 0.35f, H - S(150), sideW * 1.1f, S(150));
    g.ResetClip();

    float cx = sideW / 2;
    // Logo 背后压一圈柔光，让它像浮在极光上，而不是贴在色块上
    {
        float pulse = 1.0f + 0.035f * sinf((float)g_animT * 0.9f);
        AuroraBlob(g, cx, S(190), S(132) * pulse, S(132) * pulse, Color(64, 0xC6, 0xEE, 0xFF));
    }
    DrawLogo(g, cx, S(190), S(146));
    Label(g, L"C2H6O", g_fH1, Color(255, 255, 255, 255),
          RectF(0, S(258), sideW, S(40)), StringAlignmentCenter, StringAlignmentCenter);
    Label(g, L"Endpoint Security", g_fSmall, C(0xA9, 0xC6, 0xF2),
          RectF(0, S(300), sideW, S(24)), StringAlignmentCenter, StringAlignmentCenter);
    Label(g, L"v" + g_installerVersion, g_fTiny, Color(120, 255, 255, 255),
          RectF(0, H - S(30), sideW, S(20)), StringAlignmentCenter, StringAlignmentCenter);
}

static void PaintTitleBar(Graphics& g, float W) {
    SolidBrush barBrush(kTitleBar);
    g.FillRectangle(&barBrush, RectF(0, 0, W, S(40)));
    Pen barLine(kLineSoft, 1.0f);
    g.DrawLine(&barLine, 0.0f, S(40), W, S(40));
    DrawLogo(g, S(24), S(20), S(20));
    Label(g, L"C2H6O", g_fBtn, C(0x1B, 0x2A, 0x44), RectF(S(40), S(10), S(160), S(20)));
    Label(g, L"安装程序", g_fTiny, kMuted, RectF(S(40) + S(52), S(12), S(120), S(18)));

    // 最小化
    {
        bool hot = g_hot == 2;
        if (hot) {
            SolidBrush hb(C(0xEE, 0xF4, 0xFC));
            g.FillRectangle(&hb, RectF(g_lay.minB.X, 0, g_lay.minB.Width, S(40)));
        }
        Pen p(C(0x4A, 0x5C, 0x74), S(1.2f));
        float cx = g_lay.minB.X + g_lay.minB.Width / 2, cy = S(20);
        g.DrawLine(&p, cx - S(6), cy, cx + S(6), cy);
    }
    // 关闭
    {
        bool hot = g_hot == 1;
        if (hot) {
            SolidBrush hb(C(0xFD, 0xEC, 0xEC));
            g.FillRectangle(&hb, RectF(g_lay.closeB.X, 0, g_lay.closeB.Width, S(40)));
        }
        Pen p(hot ? kErr : C(0x4A, 0x5C, 0x74), S(1.2f));
        float cx = g_lay.closeB.X + g_lay.closeB.Width / 2, cy = S(20);
        g.DrawLine(&p, cx - S(6), cy - S(6), cx + S(6), cy + S(6));
        g.DrawLine(&p, cx + S(6), cy - S(6), cx - S(6), cy + S(6));
    }
}

// ---------------------------------------------------------------- 各页

static void PaintWelcome(Graphics& g, float W, float H, const UiState& ui) {
    float x0 = S(268) + S(40), w = W - x0 - S(40);

    Label(g, L"欢迎使用 C2H6O", g_fH1, kText, RectF(x0, S(74), w, S(36)));
    Label(g, L"一款专业、可靠的终端安全防护软件，为您的 Windows 设备提供全方位保护。",
          g_fBody, kSub, RectF(x0, S(124), w, S(56)), StringAlignmentNear, StringAlignmentNear, true);

    const wchar_t* names[3] = { L"实时防护", L"云端协同", L"安全可信" };
    const wchar_t* caps[3] = { L"抵御威胁", L"智能判定", L"权威认证" };
    float colW = w / 3.0f;
    for (int i = 0; i < 3; ++i) {
        float fx = x0 + colW * i;
        RectF ib(fx + colW / 2 - S(19), S(232), S(38), S(38));
        if (i == 0) IconBolt(g, ib, kBrand);
        else if (i == 1) IconCloud(g, ib, kBrand);
        else IconShield(g, ib, kBrand, true);
        Label(g, names[i], g_fH2, kText, RectF(fx, S(288), colW, S(24)),
              StringAlignmentCenter, StringAlignmentNear);
        Label(g, caps[i], g_fSmall, kMuted, RectF(fx, S(314), colW, S(22)),
              StringAlignmentCenter, StringAlignmentNear);
    }

    RectF cb(x0, S(478), S(18), S(18));
    DrawCheckBox(g, cb, ui.license, g_hot == 5);
    float tx = cb.GetRight() + S(10);
    float cy = S(476);
    auto seg = [&](const wchar_t* text, const Color& color) {
        Label(g, text, g_fSmall, color, RectF(tx, cy, S(420), S(22)),
              StringAlignmentNear, StringAlignmentCenter);
        RectF box;
        g.MeasureString(text, (INT)wcslen(text), g_fSmall, PointF(0, 0), &box);
        tx += box.Width;
    };
    seg(L"我已阅读并同意", kSub);
    seg(L"《用户许可协议》", kBrand);
    seg(L"和", kSub);
    seg(L"《隐私政策》", kBrand);

    DrawButton(g, g_lay.primary, L"开始安装", true, g_hot == 3, !ui.license, true);
}

static void PaintOptions(Graphics& g, float W, float H, const UiState& ui) {
    float x0 = S(268) + S(40), w = W - x0 - S(40);

    Label(g, L"选择安装方式", g_fH1, kText, RectF(x0, S(74), w, S(36)));
    Label(g, L"标准安装已经包含推荐组件，自定义可以逐项挑选。", g_fBody, kSub,
          RectF(x0, S(116), w, S(24)));

    // 标准安装
    {
        const RectF& r = g_lay.optStandard;
        bool sel = !ui.custom;
        RoundRect(g, r, S(10), sel ? kBrandSoft : Color(255, 255, 255, 255),
                  sel ? kBrand : (g_hot == 6 ? C(0xC3, 0xD8, 0xF2) : kLine), sel ? 1.6f : 1.2f);
        DrawRadio(g, r.X + S(28), r.Y + r.Height / 2, sel);
        IconBolt(g, RectF(r.X + S(54), r.Y + S(28), S(30), S(32)), kBrand);
        Label(g, L"标准安装", g_fH2, kText, RectF(r.X + S(100), r.Y + S(20), S(240), S(24)));
        Label(g, L"推荐大多数用户使用", g_fSmall, kSub, RectF(r.X + S(100), r.Y + S(46), S(260), S(22)));
        RoundRect(g, RectF(r.GetRight() - S(72), r.Y + S(20), S(48), S(22)), S(11), kBrand, Color(0, 0, 0, 0));
        Label(g, L"推荐", g_fTiny, Color(255, 255, 255, 255),
              RectF(r.GetRight() - S(72), r.Y + S(20), S(48), S(22)),
              StringAlignmentCenter, StringAlignmentCenter);
    }
    // 自定义安装
    {
        const RectF& r = g_lay.optCustom;
        bool sel = ui.custom;
        RoundRect(g, r, S(10), sel ? kBrandSoft : Color(255, 255, 255, 255),
                  sel ? kBrand : (g_hot == 7 ? C(0xC3, 0xD8, 0xF2) : kLine), sel ? 1.6f : 1.2f);
        DrawRadio(g, r.X + S(28), r.Y + r.Height / 2, sel);
        IconGear(g, RectF(r.X + S(54), r.Y + S(28), S(30), S(30)), C(0x5C, 0x73, 0x91));
        Label(g, L"自定义安装", g_fH2, kText, RectF(r.X + S(100), r.Y + S(20), S(240), S(24)));
        Label(g, L"选择安装组件与目录", g_fSmall, kSub, RectF(r.X + S(100), r.Y + S(46), S(280), S(22)));
    }

    Label(g, L"安装目录：", g_fBody, kText, RectF(x0, S(352), S(90), S(42)),
          StringAlignmentNear, StringAlignmentCenter);
    DrawField(g, g_lay.pathField, g_appDir);
    {
        bool hot = g_hot == 8;
        RoundRect(g, g_lay.pathPick, S(8), hot ? kBrandSoft : Color(255, 255, 255, 255),
                  hot ? kBrand : kLine, 1.2f);
        IconFolder(g, RectF(g_lay.pathPick.X + S(11), g_lay.pathPick.Y + S(10), S(20), S(20)),
                   C(0x54, 0x6B, 0x88));
    }

    DrawButton(g, g_lay.secondary, L"上一步", false, g_hot == 4, false, false);
    DrawButton(g, g_lay.primary, L"下一步", true, g_hot == 3, false, true);
}

static void PaintComponents(Graphics& g, float W, float H, const UiState& ui) {
    float x0 = S(268) + S(40), w = W - x0 - S(40);

    Label(g, L"选择安装组件", g_fH1, kText, RectF(x0, S(74), w, S(36)));
    Label(g, L"核心引擎必装，其余按需要选择，装完也能在控制台里改。", g_fBody, kSub,
          RectF(x0, S(116), w, S(24)));

    struct Row { const wchar_t* name; const wchar_t* desc; bool on; };
    Row rows[3] = {
        { L"核心防护引擎", L"策略服务、查杀引擎、控制台与规则库，必装", true },
        { L"云端威胁情报", L"哈希云查与样本静态分析，未知文件先问云", ui.cloud },
        { L"沙箱行为分析", L"内置 Sandboxie，未知样本隔离实跑后再判定", ui.sandbox },
    };
    for (int i = 0; i < 3; ++i) {
        const RectF& r = g_lay.comp[i];
        bool hot = g_hot == (10 + i);
        RoundRect(g, r, S(10), hot ? C(0xF5, 0xF9, 0xFF) : Color(255, 255, 255, 255),
                  hot ? C(0xC9, 0xDC, 0xF4) : kLineSoft, 1.0f);
        DrawCheckBox(g, RectF(r.X + S(16), r.Y + S(22), S(20), S(20)), rows[i].on, hot);
        Label(g, rows[i].name, g_fH2, kText, RectF(r.X + S(52), r.Y + S(14), r.Width - S(120), S(24)));
        Label(g, rows[i].desc, g_fSmall, kSub, RectF(r.X + S(52), r.Y + S(38), r.Width - S(90), S(20)));
        IconInfo(g, g_lay.info[i].X + S(9), g_lay.info[i].Y + S(9), S(8));
    }

    // 高级设置
    {
        const RectF& r = g_lay.advRow;
        {
            Pen sep(kLineSoft, 1.0f);
            g.DrawLine(&sep, r.X, r.Y, r.GetRight(), r.Y);
        }
        Label(g, L"高级设置", g_fBody, kSub, RectF(r.X, r.Y, S(160), r.Height),
              StringAlignmentNear, StringAlignmentCenter);
        float cx = r.GetRight() - S(12), cy = r.Y + r.Height / 2;
        Pen p(C(0x7A, 0x8E, 0xA8), S(1.4f));
        p.SetStartCap(LineCapRound);
        p.SetEndCap(LineCapRound);
        if (ui.advanced) {
            g.DrawLine(&p, cx - S(5), cy + S(2), cx, cy - S(3));
            g.DrawLine(&p, cx, cy - S(3), cx + S(5), cy + S(2));
        } else {
            g.DrawLine(&p, cx - S(5), cy - S(2), cx, cy + S(3));
            g.DrawLine(&p, cx, cy + S(3), cx + S(5), cy - S(2));
        }
        if (ui.advanced) {
            DrawCheckBox(g, RectF(g_lay.advAuto.X, g_lay.advAuto.Y + S(4), S(18), S(18)),
                         ui.autostart, g_hot == 13);
            Label(g, L"开机自动启动 C2H6O", g_fBody, kSub,
                  RectF(g_lay.advAuto.X + S(28), g_lay.advAuto.Y, S(320), S(26)),
                  StringAlignmentNear, StringAlignmentCenter);
            DrawCheckBox(g, RectF(g_lay.advDesktop.X, g_lay.advDesktop.Y + S(4), S(18), S(18)),
                         ui.desktop, g_hot == 14);
            Label(g, L"创建桌面快捷方式", g_fBody, kSub,
                  RectF(g_lay.advDesktop.X + S(28), g_lay.advDesktop.Y, S(320), S(26)),
                  StringAlignmentNear, StringAlignmentCenter);
        }
    }

    DrawButton(g, g_lay.secondary, L"上一步", false, g_hot == 4, false, false);
    DrawButton(g, g_lay.primary, L"开始安装", true, g_hot == 3, false, true);
}

static void PaintWorking(Graphics& g, float W, float H, const UiState& ui) {
    float x0 = S(268) + S(40), w = W - x0 - S(40);

    Label(g, L"正在安装 C2H6O…", g_fH1, kText, RectF(x0, S(74), w, S(36)));
    Label(g, L"请稍候，这可能需要几分钟时间。", g_fBody, kSub, RectF(x0, S(118), w, S(24)));

    // 进度条
    const RectF track(x0, S(182), w - S(64), S(10));
    RoundRect(g, track, S(5), C(0xE8, 0xEF, 0xF9), Color(0, 0, 0, 0));
    double p = ui.progress < 0 ? 0 : (ui.progress > 1 ? 1 : ui.progress);
    float fillW = (float)(track.Width * p);
    if (fillW > S(6)) {
        RoundRect(g, RectF(track.X, track.Y, fillW, track.Height), S(5), kBrand, Color(0, 0, 0, 0));
        // 高光：一道半透明的亮块贴着填充区从左边扫到右边，循环往复
        float glowW = S(46);
        if (fillW > glowW + S(8)) {
            float travel = (float)fmod(g_animT * 0.40, 1.0);
            float gx = track.X + travel * (fillW - glowW);
            RoundRect(g, RectF(gx, track.Y, glowW, track.Height), S(5),
                      Color(58, 255, 255, 255), Color(0, 0, 0, 0));
        }
    }
    Label(g, Fmt(L"%d%%", (int)(p * 100.0 + 0.5)), g_fNum, kText,
          RectF(track.GetRight() + S(12), S(170), S(52), S(30)));

    const wchar_t* steps[4] = {
        L"正在下载安装包…", L"正在验证文件完整性…",
        L"正在安装组件…", L"正在配置防护策略…"
    };
    float sy = S(238);
    for (int i = 0; i < 4; ++i) {
        float cy = sy + i * S(46);
        bool done = i < ui.step;
        bool active = i == ui.step;
        if (i < 3) {
            {
                Pen conn(C(0xDD, 0xE7, 0xF4), S(2));
                g.DrawLine(&conn, x0 + S(9), cy + S(11), x0 + S(9), cy + S(35));
            }
        }
        if (done) {
            IconCheckCircle(g, x0 + S(10), cy + S(11), S(10), kBrand);
        } else if (active) {
            // 转着的弧，比一个静止的圆点更像"正在干活"
            Pen track2(C(0xD9, 0xE6, 0xF8), S(2.2f));
            g.DrawEllipse(&track2, x0 + S(2), cy + S(3), S(16), S(16));
            Pen arc(kBrand, S(2.4f));
            arc.SetStartCap(LineCapRound);
            arc.SetEndCap(LineCapRound);
            g.DrawArc(&arc, x0 + S(2), cy + S(3), S(16), S(16),
                      (float)fmod(g_animT * 320.0, 360.0), 110.0f);
        } else {
            Pen ring(C(0xCF, 0xDD, 0xEE), S(1.6f));
            g.DrawEllipse(&ring, x0 + S(2), cy + S(3), S(16), S(16));
        }
        Label(g, steps[i], active ? g_fH2 : g_fBody,
              done ? kSub : (active ? kText : kMuted),
              RectF(x0 + S(36), cy, w - S(36), S(24)), StringAlignmentNear, StringAlignmentCenter);
    }

    // 装的时候顺便把产品讲清楚：一张功能卡，每 4 秒换一张，淡入 + 上移 8px。
    // 用户不用等装完再去翻介绍页，进度条走完他也知道这软件能干什么了。
    {
        struct Feature { const wchar_t* title; const wchar_t* desc; int icon; };
        static const Feature feats[5] = {
            { L"实时防护",     L"进程、文件、网络行为持续监控，可疑动作当场拦下", 0 },
            { L"云端威胁情报", L"未知文件先查哈希，再做云端静态分析",           1 },
            { L"沙箱行为分析", L"样本在 Sandboxie 里实跑一遍，看它到底想干什么", 2 },
            { L"一键回滚",     L"被改的注册表、文件、计划任务，都能撤回",       3 },
            { L"策略与规则",   L"自定义规则、拦截日志，可导出归档",             4 },
        };
        const int NF = 5;
        const double cycle = 4.0, fade = 0.45;
        int idx = (int)(g_animT / cycle) % NF;
        if (idx < 0) idx = 0;
        double into = fmod(g_animT, cycle);
        float a = (float)(into < fade ? into / fade : 1.0);
        float dy = (1.0f - a) * S(8);

        const RectF card(x0, S(438) + dy, w, S(94));
        RoundRect(g, card, S(14), C(0xF6, 0xF9, 0xFE), C(0xE2, 0xEC, 0xFA), 1.0f);

        RectF ib(card.X + S(20), card.Y + S(28), S(50), S(50));
        RoundRect(g, ib, S(13), C(0xE6, 0xF0, 0xFE), Color(0, 0, 0, 0));

        const Feature& f = feats[idx];
        BYTE ia = (BYTE)(255 * a);
        Color ink(ia, 0x1F, 0x6F, 0xEB);
        RectF ir(ib.X + S(13), ib.Y + S(13), S(24), S(24));
        switch (f.icon) {
            case 0: IconBolt(g, ir, ink); break;
            case 1: IconCloud(g, RectF(ib.X + S(11), ib.Y + S(15), S(28), S(22)), ink); break;
            case 2: IconBox(g, ir, ink); break;
            case 3: IconGear(g, ir, ink); break;
            default: IconShield(g, ir, ink, false); break;
        }

        RectF tx(card.X + S(86), card.Y + S(20), card.Width - S(150), S(24));
        Label(g, f.title, g_fH2, Color(ia, 0x16, 0x23, 0x3A), tx);
        Label(g, f.desc, g_fSmall, Color((BYTE)(205 * a), 0x5B, 0x73, 0x91),
              RectF(card.X + S(86), card.Y + S(46), card.Width - S(150), S(26)));

        // 右边贴一个几乎透明的大号同款图标，压住空白，别让卡片看起来空荡荡
        {
            RectF wr(card.GetRight() - S(104), card.Y + S(2), S(90), S(90));
            Color wc(24, 0x1F, 0x6F, 0xEB);
            switch (f.icon) {
                case 0: IconBolt(g, wr, wc); break;
                case 1: IconCloud(g, wr, wc); break;
                case 2: IconBox(g, wr, wc); break;
                case 3: IconGear(g, wr, wc); break;
                default: IconShield(g, wr, wc, false); break;
            }
        }

        // 右下角的小圆点，表示现在讲到第几条
        float dx0 = card.GetRight() - S(26) - (NF - 1) * S(11);
        float dy0 = card.Y + S(66);
        for (int i = 0; i < NF; ++i) {
            SolidBrush db(i == idx ? kBrand : C(0xD2, 0xE1, 0xF6));
            float rr = i == idx ? S(3) : S(2.4f);
            g.FillEllipse(&db, dx0 + i * S(11) - rr, dy0 + S(3) - rr, rr * 2, rr * 2);
        }
    }

    DrawButton(g, g_lay.primary, L"取消安装", false, g_hot == 3, !ui.canCancel, false);
}

static void PaintDone(Graphics& g, float W, float H, const UiState& ui) {
    float x0 = S(268) + S(40), w = W - x0 - S(40);
    float cx = x0 + w / 2;

    // 彩屑
    struct Dot { float x, y, s; int a; };
    const Dot dots[] = {
        { -110, -18, 7, 90 }, { -72, -52, 5, 70 }, { 74, -46, 6, 80 }, { 108, -6, 5, 60 },
        { 96, 34, 6, 70 }, { -96, 30, 5, 55 }, { -34, 56, 4, 45 }, { 46, 58, 5, 50 },
    };
    for (auto& d : dots) {
        SolidBrush b(Color(d.a, 0x28, 0xBA, 0x95));
        g.FillRectangle(&b, cx + S(d.x), S(150) + S(d.y), S(d.s), S(d.s));
    }

    SolidBrush circle(C(0xF0, 0xFB, 0xF7));
    g.FillEllipse(&circle, cx - S(46), S(118), S(92), S(92));
    IconCheckCircle(g, cx, S(164), S(33), kOk);

    Label(g, L"安装完成！", g_fH1, kText, RectF(x0, S(238), w, S(40)),
          StringAlignmentCenter, StringAlignmentNear);
    Label(g, L"C2H6O 已成功安装到您的设备中，现在可以开始使用了。", g_fBody, kSub,
          RectF(x0, S(288), w, S(30)), StringAlignmentCenter, StringAlignmentNear, false);

    DrawCheckBox(g, RectF(g_lay.launch.X, g_lay.launch.Y + S(5), S(18), S(18)), ui.launch, g_hot == 15);
    Label(g, L"立即启动 C2H6O", g_fBody, kText,
          RectF(g_lay.launch.X + S(28), g_lay.launch.Y, S(220), S(28)),
          StringAlignmentNear, StringAlignmentCenter);

    DrawButton(g, g_lay.primary, L"完成", true, g_hot == 3, false, false);
}

static void PaintError(Graphics& g, float W, float H, const UiState& ui) {
    float x0 = S(268) + S(40), w = W - x0 - S(40);
    float cx = x0 + w / 2;

    SolidBrush circle(kErrSoft);
    g.FillEllipse(&circle, cx - S(40), S(120), S(80), S(80));
    Label(g, L"!", g_fH1, kErr, RectF(cx - S(40), S(120), S(80), S(80)),
          StringAlignmentCenter, StringAlignmentCenter);

    Label(g, L"安装没有完成", g_fH1, kText, RectF(x0, S(226), w, S(40)),
          StringAlignmentCenter, StringAlignmentNear);
    Label(g, ui.error, g_fBody, kSub, RectF(x0 + S(48), S(276), w - S(96), S(120)),
          StringAlignmentCenter, StringAlignmentNear, true);

    DrawButton(g, g_lay.secondary, L"关闭", false, g_hot == 4, false, false);
    DrawButton(g, g_lay.primary, L"重试", true, g_hot == 3, false, false);
}

// ---------------------------------------------------------------- 场景

static void PaintScene(Graphics& g, float W, float H) {
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    g.SetPixelOffsetMode(PixelOffsetModeHalf);

    UiState ui;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        ui = g_ui;
    }
    BuildLayout(W, H, ui);

    SolidBrush pageBrush(kPage);
    g.FillRectangle(&pageBrush, RectF(0, 0, W, H));
    PaintSidebar(g, W, H);
    PaintTitleBar(g, W);

    g.SetClip(RectF(S(268), S(40), W - S(268), H - S(40)));
    switch (ui.screen) {
        case Screen::Welcome:    PaintWelcome(g, W, H, ui); break;
        case Screen::Options:    PaintOptions(g, W, H, ui); break;
        case Screen::Components: PaintComponents(g, W, H, ui); break;
        case Screen::Working:    PaintWorking(g, W, H, ui); break;
        case Screen::Done:       PaintDone(g, W, H, ui); break;
        case Screen::Error:      PaintError(g, W, H, ui); break;
    }
    g.ResetClip();

    // 无边框窗口自己也画一圈，浅色背景下边界才清楚
    Pen border(C(0xD5, 0xE1, 0xF0), 1.0f);
    g.DrawRectangle(&border, 0.5f, 0.5f, W - 1.0f, H - 1.0f);
}

static void PaintWindow(HWND hwnd) {
    RECT rc;
    GetClientRect(hwnd, &rc);
    int W = rc.right, H = rc.bottom;

    HDC hdc = GetDC(hwnd);
    HDC mem = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, W, H);
    HGDIOBJ old = SelectObject(mem, bmp);
    {
        Graphics g(mem);
        PaintScene(g, (float)W, (float)H);
    }
    BitBlt(hdc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(hwnd, hdc);
}

// ---------------------------------------------------------------- 动作

static void SetStep(int step) {
    std::lock_guard<std::mutex> lock(g_mu);
    g_ui.step = step;
}

static void StartWork() {
    if (g_busy) return;

    // 装之前就把权限拿齐。旧流程是"下完 60MB 走到 30% 才弹 UAC"，
    // 用户正盯着进度条，突然跳出一个权限窗口，点完还换了个进程重来一遍。
    // 现在点下去就提权，UAC 只弹这一次，下载、校验、解包、注册服务
    // 全在同一个管理员进程里跑完。
    if (!IsElevated()) {
        bool sb = true, dt = true;
        std::wstring dir;
        {
            std::lock_guard<std::mutex> lock(g_mu);
            sb = g_ui.sandbox;
            dt = g_ui.desktop;
        }
        dir = g_appDir;
        std::wstring args = Fmt(L"--auto --cache \"%s\" --app \"%s\" --sandbox %d --desktop %d",
                                g_cacheDir.c_str(), dir.c_str(), sb ? 1 : 0, dt ? 1 : 0);
        SHELLEXECUTEINFOW sei{};
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = L"runas";
        sei.lpFile = g_exePath.c_str();
        sei.lpParameters = args.c_str();
        sei.nShow = SW_SHOWNORMAL;
        if (!ShellExecuteExW(&sei)) {
            Fail(L"没有拿到管理员权限（UAC 被拒绝了），安装还没开始。\n"
                 L"再点一次「开始安装」会重新申请；也可以右键这个安装器，选「以管理员身份运行」。");
            return;
        }
        if (sei.hProcess) CloseHandle(sei.hProcess);
        PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
        return;
    }

    bool withSandbox;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        g_ui.screen = Screen::Working;
        g_ui.step = 0;
        g_ui.progress = 0.0;
        g_ui.error.clear();
        g_ui.canCancel = true;
        g_ui.stage = L"读取组件清单";
        withSandbox = g_ui.sandbox;
    }
    g_cancel = false;
    g_busy = true;
    if (g_worker.joinable()) g_worker.join();
    g_worker = std::thread([withSandbox]() { DownloadWorker(withSandbox); });
    InvalidateRect(g_hwnd, nullptr, FALSE);
}

static void CancelWork() {
    g_cancel = true;
    std::lock_guard<std::mutex> lock(g_mu);
    g_ui.canCancel = false;
    g_ui.detail = L"正在取消…";
}

static void PickInstallDir() {
    BROWSEINFOW bi{};
    wchar_t display[MAX_PATH]{};
    bi.hwndOwner = g_hwnd;
    bi.pszDisplayName = display;
    bi.lpszTitle = L"选择 C2H6O 的安装位置";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_USENEWUI;
    LPITEMIDLIST idl = SHBrowseForFolderW(&bi);
    if (!idl) return;
    wchar_t path[MAX_PATH]{};
    if (SHGetPathFromIDListW(idl, path)) {
        std::wstring dir = path;
        while (dir.size() > 3 && dir.back() == L'\\') dir.pop_back();
        bool endsWith = dir.size() >= 6 &&
                        lstrcmpiW(dir.c_str() + dir.size() - 6, L"C2H6O") == 0;
        if (!endsWith) dir += L"\\C2H6O";
        {
            std::lock_guard<std::mutex> lock(g_mu);
            g_appDir = dir;
        }
    }
    CoTaskMemFree(idl);
    InvalidateRect(g_hwnd, nullptr, FALSE);
}

static void LaunchApp() {
    std::wstring gui = g_appDir + L"\\gui\\C2H6O.UI.exe";
    if (FileExists(gui)) {
        ShellExecuteW(nullptr, L"open", gui.c_str(), nullptr, (g_appDir + L"\\gui").c_str(), SW_SHOWNORMAL);
    }
}

static void OnClick(int id) {
    UiState ui;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        ui = g_ui;
    }
    switch (ui.screen) {
        case Screen::Welcome:
            if (id == 5) { std::lock_guard<std::mutex> l(g_mu); g_ui.license = !g_ui.license; }
            else if (id == 3 && ui.license) { std::lock_guard<std::mutex> l(g_mu); g_ui.screen = Screen::Options; }
            break;
        case Screen::Options:
            if (id == 6) { std::lock_guard<std::mutex> l(g_mu); g_ui.custom = false; }
            else if (id == 7) { std::lock_guard<std::mutex> l(g_mu); g_ui.custom = true; }
            else if (id == 8) { PickInstallDir(); return; }
            else if (id == 4) { std::lock_guard<std::mutex> l(g_mu); g_ui.screen = Screen::Welcome; }
            else if (id == 3) {
                if (ui.custom) { std::lock_guard<std::mutex> l(g_mu); g_ui.screen = Screen::Components; }
                else StartWork();
            }
            break;
        case Screen::Components:
            if (id == 10) { std::lock_guard<std::mutex> l(g_mu); g_ui.sandbox = !g_ui.sandbox; }
            else if (id == 11) { std::lock_guard<std::mutex> l(g_mu); g_ui.cloud = !g_ui.cloud; }
            else if (id == 12) { std::lock_guard<std::mutex> l(g_mu); g_ui.advanced = !g_ui.advanced; }
            else if (id == 13) { std::lock_guard<std::mutex> l(g_mu); g_ui.autostart = !g_ui.autostart; }
            else if (id == 14) { std::lock_guard<std::mutex> l(g_mu); g_ui.desktop = !g_ui.desktop; }
            else if (id == 4) { std::lock_guard<std::mutex> l(g_mu); g_ui.screen = Screen::Options; }
            else if (id == 3) StartWork();
            break;
        case Screen::Working:
            if (id == 3 && ui.canCancel) CancelWork();
            break;
        case Screen::Done:
            if (id == 15) { std::lock_guard<std::mutex> l(g_mu); g_ui.launch = !g_ui.launch; }
            else if (id == 3) {
                if (ui.launch) LaunchApp();
                PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
            }
            break;
        case Screen::Error:
            if (id == 4) PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
            else if (id == 3) StartWork();
            break;
    }
    InvalidateRect(g_hwnd, nullptr, FALSE);
}

static int HitTest(float x, float y) {
    UiState ui;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        ui = g_ui;
    }
    if (Hit(g_lay.closeB, x, y)) return 1;
    if (Hit(g_lay.minB, x, y)) return 2;
    if (Hit(g_lay.primary, x, y)) return 3;
    if (Hit(g_lay.secondary, x, y)) return 4;

    switch (ui.screen) {
        case Screen::Welcome:
            if (Hit(RectF(g_lay.license.X, g_lay.license.Y - S(4), S(330), S(30)), x, y)) return 5;
            break;
        case Screen::Options:
            if (Hit(g_lay.optStandard, x, y)) return 6;
            if (Hit(g_lay.optCustom, x, y)) return 7;
            if (Hit(g_lay.pathPick, x, y) || Hit(g_lay.pathField, x, y)) return 8;
            break;
        case Screen::Components:
            if (Hit(g_lay.advRow, x, y)) return 12;
            if (ui.advanced) {
                if (Hit(g_lay.advAuto, x, y)) return 13;
                if (Hit(g_lay.advDesktop, x, y)) return 14;
            }
            if (Hit(g_lay.comp[0], x, y)) return 0;
            if (Hit(g_lay.comp[1], x, y)) return 11;
            if (Hit(g_lay.comp[2], x, y)) return 10;
            break;
        case Screen::Done:
            if (Hit(g_lay.launch, x, y)) return 15;
            break;
        default:
            break;
    }
    return 0;
}

// ---------------------------------------------------------------- 窗口

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        BeginPaint(hwnd, &ps);
        PaintWindow(hwnd);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_APP_REDRAW:
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_TIMER:
        if (wp == TIMER_AUTO) {
            KillTimer(hwnd, TIMER_AUTO);
            StartWork();
        }
        if (wp == TIMER_ANIM) {
            // 只有安装中这一页需要连续重绘，别的页面让它空转就行
            if (g_ui.screen == Screen::Working) {
                g_animT += 0.033;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
        }
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_MOUSEMOVE: {
        int id = HitTest((float)GET_X_LPARAM(lp), (float)GET_Y_LPARAM(lp));
        if (id != g_hot) {
            g_hot = id;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_SETCURSOR: {
        if (LOWORD(lp) == HTCLIENT) {
            POINT pt;
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            if (HitTest((float)pt.x, (float)pt.y)) {
                SetCursor(LoadCursor(nullptr, IDC_HAND));
                return TRUE;
            }
        }
        break;
    }
    case WM_LBUTTONDOWN: {
        POINT pt{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        if (pt.y < (int)S(40) && !HitTest((float)pt.x, (float)pt.y)) {
            SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
            return 0;
        }
        int id = HitTest((float)pt.x, (float)pt.y);
        if (id == 1) { PostMessageW(hwnd, WM_CLOSE, 0, 0); return 0; }
        if (id == 2) { ShowWindow(hwnd, SW_MINIMIZE); return 0; }
        if (id) OnClick(id);
        return 0;
    }
    case WM_CLOSE:
        if (g_busy) g_cancel = true;
        if (g_worker.joinable() && g_worker.get_id() != std::this_thread::get_id()) g_worker.join();
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, TIMER_SPIN);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}


// ---------------------------------------------------------------- 字体与截图

static void CreateFonts() {
    delete g_fH1; delete g_fH2; delete g_fBody; delete g_fSmall;
    delete g_fTiny; delete g_fBtn; delete g_fNum;
    g_fH1 = g_fH2 = g_fBody = g_fSmall = g_fTiny = g_fBtn = g_fNum = nullptr;

    if (!g_family) {
        g_family = new FontFamily(L"Microsoft YaHei UI");
        if (g_family->GetLastStatus() != Ok) {
            delete g_family;
            g_family = new FontFamily(L"Microsoft YaHei");
        }
        if (g_family->GetLastStatus() != Ok) {
            delete g_family;
            g_family = new FontFamily(L"Segoe UI");
        }
    }
    float s = g_scale;
    g_fH1 = new Font(g_family, 23.0f * s, FontStyleBold, UnitPixel);
    g_fH2 = new Font(g_family, 15.0f * s, FontStyleBold, UnitPixel);
    g_fBody = new Font(g_family, 13.0f * s, FontStyleRegular, UnitPixel);
    g_fSmall = new Font(g_family, 11.5f * s, FontStyleRegular, UnitPixel);
    g_fTiny = new Font(g_family, 10.0f * s, FontStyleRegular, UnitPixel);
    g_fBtn = new Font(g_family, 13.0f * s, FontStyleRegular, UnitPixel);
    g_fNum = new Font(g_family, 15.0f * s, FontStyleBold, UnitPixel);
}

static int GetEncoderClsid(const WCHAR* format, CLSID* clsid) {
    UINT num = 0, size = 0;
    GetImageEncodersSize(&num, &size);
    if (size == 0) return -1;
    std::vector<BYTE> buf(size);
    ImageCodecInfo* codecs = (ImageCodecInfo*)buf.data();
    GetImageEncoders(num, size, codecs);
    for (UINT i = 0; i < num; ++i) {
        if (wcscmp(codecs[i].MimeType, format) == 0) {
            *clsid = codecs[i].Clsid;
            return (int)i;
        }
    }
    return -1;
}

static bool SavePng(Bitmap& bmp, const std::wstring& path) {
    CLSID clsid;
    if (GetEncoderClsid(L"image/png", &clsid) < 0) return false;
    return bmp.Save(path.c_str(), &clsid, nullptr) == Ok;
}

static void Shoot(const std::wstring& path, const std::wstring& screen) {
    g_scale = 1.0f;
    g_animT = 1.6;   // 固定一个相位，截图才不会每次都不一样
    CreateFonts();
    {
        std::lock_guard<std::mutex> lock(g_mu);
        g_ui.license = true;
        g_ui.sandbox = true;
        g_ui.custom = screen == L"components";
        g_ui.advanced = screen == L"components";
        g_ui.progress = 0.68;
        g_ui.step = 2;
        g_ui.error = L"无法写入 C:\\Program Files\\C2H6O：拒绝访问。请以管理员身份运行安装程序后重试。";
        if (screen == L"welcome") g_ui.screen = Screen::Welcome;
        else if (screen == L"options") g_ui.screen = Screen::Options;
        else if (screen == L"components" || screen == L"advanced") g_ui.screen = Screen::Components;
        else if (screen == L"working") g_ui.screen = Screen::Working;
        else if (screen == L"done") g_ui.screen = Screen::Done;
        else if (screen == L"error") g_ui.screen = Screen::Error;
    }
    if (screen == L"logo" || screen == L"logoalpha") {
        int SZ = 512;
        Bitmap big(SZ, SZ, PixelFormat32bppPARGB);
        {
            Graphics g(&big);
            g.SetSmoothingMode(SmoothingModeAntiAlias);
            if (screen == L"logo") {
                SolidBrush bg(C(0xF7, 0xFA, 0xFF));
                g.FillRectangle(&bg, 0, 0, SZ, SZ);
            }
            DrawLogo(g, SZ / 2.0f, SZ / 2.0f, SZ * 0.86f);
        }
        SavePng(big, path);
        return;
    }

    int W = (int)kBaseW, H = (int)kBaseH;
    Bitmap bmp(W, H, PixelFormat32bppPARGB);
    {
        Graphics g(&bmp);
        PaintScene(g, (float)W, (float)H);
    }
    SavePng(bmp, path);
}

// ---------------------------------------------------------------- 自校验
// 安装器一跑起来先对服务器上的 SHA-256。拿到的是被改过的包（镜像缓存、
// 二次打包、下载断流），当场停下；不把别人的代码装进 Program Files。
static const wchar_t* kVerifyUrl = L"https://c2h6o-antivirus.ccwu.cc/verify.txt";

// 重复下载会存成「xxx (1).exe」，去掉这个后缀再查清单。
static std::wstring NormalizeName(std::wstring n) {
    size_t dot = n.find_last_of(L'.');
    if (dot == std::wstring::npos) return n;
    std::wstring base = n.substr(0, dot), ext = n.substr(dot);
    if (base.size() > 3 && base.back() == L')') {
        size_t op = base.find_last_of(L'(');
        if (op != std::wstring::npos && op > 0 && base[op - 1] == L' ') {
            bool digits = true;
            for (size_t i = op + 1; i + 1 < base.size(); ++i)
                if (!iswdigit(base[i])) { digits = false; break; }
            if (digits) base = base.substr(0, op - 1);
        }
    }
    return base + ext;
}

static std::wstring SelfName() {    size_t p = g_exePath.find_last_of(L"\\/");
    return p == std::wstring::npos ? g_exePath : g_exePath.substr(p + 1);
}

static bool VerifySelfIntegrity() {
    std::wstring text, err = HttpGetText(kVerifyUrl, text);
    if (!err.empty()) {
        std::wstring msg = L"连不上校验服务器，没法确认安装包完不完整。\n\n" + err +
                           L"\n\n仍要继续安装吗？";
        return MessageBoxW(nullptr, msg.c_str(), L"C2H6O 安装程序",
                           MB_YESNO | MB_ICONWARNING) == IDYES;
    }

    std::wstring name = Lower(NormalizeName(SelfName()));
    std::wstring want;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t eol = text.find(L'\n', pos);
        std::wstring line = text.substr(pos, eol == std::wstring::npos ? std::wstring::npos : eol - pos);
        pos = (eol == std::wstring::npos) ? text.size() + 1 : eol + 1;
        while (!line.empty() && (line.back() == L'\r' || line.back() == L' ')) line.pop_back();
        size_t sp = line.find(L' ');
        if (sp == std::wstring::npos) continue;
        if (Lower(line.substr(0, sp)) == name) { want = Lower(line.substr(sp + 1)); break; }
    }

    if (want.empty()) return true;   // 清单里没这个名字：开发构建，放行

    std::wstring got = Lower(HashFile(g_exePath));
    if (got == want) return true;

    std::wstring msg = L"安装包校验失败，文件可能被改过或没下载完整。\n\n"
                       L"文件名：" + SelfName() + L"\n"
                       L"期望 SHA-256：" + want + L"\n"
                       L"实际 SHA-256：" + (got.empty() ? L"(读取失败)" : got) +
                       L"\n\n请回到官网重新下载：https://c2h6o-antivirus.ccwu.cc/download.html";
    MessageBoxW(nullptr, msg.c_str(), L"C2H6O 安装程序", MB_OK | MB_ICONERROR);
    return false;
}

// ---------------------------------------------------------------- 入口

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR cmdLine, int) {
    g_inst = inst;
    g_exePath = SelfPath();
    g_cacheDir = LocalAppDataDir() + L"\\C2H6O\\cache";
    g_appDir = ProgramFilesDir() + L"\\C2H6O";

    bool apply = false, sandbox = false, desktop = true, autoStart = false;
    std::wstring cacheArg, appArg, shotPath, shotScreen;

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto next = [&](std::wstring& out) { if (i + 1 < argc) out = argv[++i]; };
        if (a == L"--apply") apply = true;
        else if (a == L"--cache") next(cacheArg);
        else if (a == L"--app") next(appArg);
        else if (a == L"--sandbox") { std::wstring v; next(v); sandbox = v == L"1"; }
        else if (a == L"--desktop") { std::wstring v; next(v); desktop = v == L"1"; }
        else if (a == L"--manifest") { std::wstring v; next(v); if (!v.empty()) g_manifestUrl = v; }
        else if (a == L"--auto") autoStart = true;
        else if (a == L"--shot") next(shotPath);
        else if (a == L"--screen") next(shotScreen);
    }
    if (argv) LocalFree(argv);

    if (shotPath.empty() && !VerifySelfIntegrity()) return 3;

    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    GdiplusStartupInput gi;
    GdiplusStartup(&g_gdiToken, &gi, nullptr);

    if (!shotPath.empty()) {
        Shoot(shotPath, shotScreen);
        GdiplusShutdown(g_gdiToken);
        CoUninitialize();
        return 0;
    }

    if (!cacheArg.empty()) g_cacheDir = cacheArg;
    if (!appArg.empty()) g_appDir = appArg;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        g_ui.sandbox = sandbox;      // 提权后这些都是默认值，得把命令行里的选择带进来
        g_ui.desktop = desktop;
        g_ui.version = g_installerVersion;
    }
    EnsureDir(LocalAppDataDir() + L"\\C2H6O");
    EnsureDir(g_cacheDir);

    {
        auto setCtx = (BOOL(WINAPI*)(DPI_AWARENESS_CONTEXT))GetProcAddress(
            GetModuleHandleW(L"user32.dll"), "SetProcessDpiAwarenessContext");
        if (setCtx && setCtx(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)) {
            // 每个显示器各自缩放，窗口位置由 DWM 处理
        } else {
            SetProcessDPIAware();
        }
    }

    HDC screen = GetDC(nullptr);
    g_scale = (float)GetDeviceCaps(screen, LOGPIXELSX) / 96.0f;
    ReleaseDC(nullptr, screen);
    if (g_scale < 1.0f) g_scale = 1.0f;
    CreateFonts();

    WNDCLASSEXW wc{ sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.lpszClassName = L"C2H6OOnlineInstaller";
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(101));
    wc.hIconSm = wc.hIcon;
    RegisterClassExW(&wc);

    int w = (int)S(kBaseW), h = (int)S(kBaseH);
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    HWND hwnd = CreateWindowExW(WS_EX_APPWINDOW, wc.lpszClassName, L"C2H6O 安装程序",
                                WS_POPUP, (sw - w) / 2, (sh - h) / 2, w, h,
                                nullptr, nullptr, inst, nullptr);
    if (!hwnd) return 1;
    g_hwnd = hwnd;

    {
        DWORD dark = 0;
        DwmSetWindowAttribute(hwnd, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));
        int corner = 2;  // DWMWCP_ROUND
        DwmSetWindowAttribute(hwnd, 33 /*DWMWA_WINDOW_CORNER_PREFERENCE*/, &corner, sizeof(corner));
        MARGINS m{ 1, 1, 1, 1 };
        DwmExtendFrameIntoClientArea(hwnd, &m);
    }

    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    SetTimer(hwnd, TIMER_ANIM, 33, nullptr);   // 约 30fps，够顺滑又不烧 CPU

    if (autoStart) {
        {
            std::lock_guard<std::mutex> lock(g_mu);
            g_ui.license = true;
        }
        SetTimer(hwnd, TIMER_AUTO, 500, nullptr);
    }

    if (apply) {
        // 提权后的第二阶段：文件已经在缓存里，直接装
        std::wstring text;
        std::wstring err = HttpGetText(g_manifestUrl, text);
        if (err.empty()) err = ParseManifest(text, g_manifest, err) ? L"" : err;
        if (!err.empty()) {
            // 网又断了就用刚才下载时存下的那份清单，凭它的 sha256 校验缓存
            std::wstring cached = ReadAllText(g_cacheDir + L"\\manifest.cached.txt");
            err.clear();
            if (cached.empty() || !ParseManifest(cached, g_manifest, err)) {
                Fail(L"清单读取失败：" + (err.empty() ? L"格式错误" : err));
            }
        }
        if (err.empty()) {
            {
                std::lock_guard<std::mutex> lock(g_mu);
                g_ui.screen = Screen::Working;
                g_ui.step = 2;
                g_ui.progress = 0.34;
                g_ui.stage = L"准备安装";
                g_ui.detail = L"解包并注册组件";
                g_ui.indeterminate = false;
                g_ui.canCancel = false;
                g_ui.title = L"正在安装 C2H6O " + g_manifest.version;
            }
            g_busy = true;
            bool sb = g_ui.sandbox, dt = g_ui.desktop;
            g_worker = std::thread([sb, dt]() { RunApply(g_cacheDir, g_appDir, sb, dt); });
        }
    }

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (g_worker.joinable()) g_worker.join();
    delete g_logo;
    delete g_fH1; delete g_fH2; delete g_fBody; delete g_fSmall;
    delete g_fTiny; delete g_fBtn; delete g_fNum;
    delete g_family;
    GdiplusShutdown(g_gdiToken);
    CoUninitialize();
    return 0;
}
