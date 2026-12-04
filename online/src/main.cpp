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

// ---------------------------------------------------------------- 颜色

static Color C(int r, int g, int b, int a = 255) { return Color(a, r, g, b); }

static const Color kBgTop      = C(0x0B, 0x12, 0x20);
static const Color kBgBottom   = C(0x11, 0x1B, 0x2A);
static const Color kCard       = C(0x10, 0x1A, 0x28);
static const Color kCardHover  = C(0x14, 0x20, 0x31);
static const Color kStroke     = C(0x1E, 0x2C, 0x3F);
static const Color kText       = C(0xE7, 0xEF, 0xF8);
static const Color kDim        = C(0x8C, 0xA0, 0xB6);
static const Color kFaint      = C(0x5D, 0x70, 0x86);
static const Color kAccent     = C(0x22, 0xD3, 0xEE);
static const Color kAccentSoft = C(0x0E, 0x3B, 0x46);
static const Color kOnAccent   = C(0x04, 0x25, 0x2C);
static const Color kError      = C(0xF8, 0x71, 0x71);
static const Color kWarn       = C(0xF5, 0x9E, 0x0B);
static const Color kOk         = C(0x34, 0xD3, 0x99);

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

enum class Screen { Ready, Working, Done, Error };

struct UiState {
    Screen screen = Screen::Ready;
    std::wstring title = L"安装 C2H6O";
    std::wstring stage = L"正在准备";
    std::wstring detail;
    std::wstring error;
    std::wstring version;
    double progress = 0.0;
    double spin = 0.0;
    bool indeterminate = false;
    bool sandbox = false;
    bool desktop = true;
    bool canCancel = true;
    bool launchAvailable = false;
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
static std::wstring g_installerVersion = L"0.5.1";

static Manifest g_manifest;
static std::mutex g_mu;
static UiState g_ui;
static std::atomic<bool> g_cancel{ false };
static std::thread g_worker;
static bool g_busy = false;

static FontFamily* g_family = nullptr;
static Font* g_fTitle = nullptr;
static Font* g_fSub = nullptr;
static Font* g_fBody = nullptr;
static Font* g_fSmall = nullptr;
static Font* g_fTiny = nullptr;
static Font* g_fNum = nullptr;
static Font* g_fBtn = nullptr;

struct Layout {
    RECT close{};
    RECT primary{};
    RECT secondary{};
    RECT optSandbox{};
    RECT optDesktop{};
    RECT pathPick{};
};
static Layout g_lay;
static bool g_hoverPrimary = false, g_hoverSecondary = false, g_hoverClose = false;
static bool g_hoverSandbox = false, g_hoverDesktop = false, g_hoverPath = false;

#define WM_APP_REDRAW (WM_APP + 1)
#define TIMER_SPIN 1
#define TIMER_AUTO 2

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
    SetStage(L"注册策略服务", L"C2H6OAgent · 开机自启", 0.8);
    std::wstring ps = L"\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\"";
    std::wstring svcCmd = ps + L" -NoProfile -ExecutionPolicy Bypass -File \"" + appDir +
                          L"\\scripts\\install-policy-service.ps1\" -AppDir \"" + appDir + L"\" -AllowStartFailure";
    if (!RunHidden(svcCmd, code) || code != 0) {
        Fail(Fmt(L"策略服务注册失败（退出码 %lu）。\n日志：C:\\C2H6O\\data\\install-service.log", code));
        return false;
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

    std::lock_guard<std::mutex> lock(g_mu);
    g_ui.progress = 0.26;
    PostMessageW(g_hwnd, WM_APP_REDRAW, 0, 0);

    if (IsElevated()) {
        RunApply(g_cacheDir, g_appDir, withSandbox, g_ui.desktop);
    } else {
        // 交给提权后的自己：UAC 只弹一次，装完由新进程显示结果
        std::wstring args = Fmt(L"--apply --cache \"%s\" --app \"%s\" --sandbox %d --desktop %d",
                                g_cacheDir.c_str(), g_appDir.c_str(), withSandbox ? 1 : 0,
                                g_ui.desktop ? 1 : 0);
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

// ---------------------------------------------------------------- 绘图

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
    path.AddArc(r.X, r.Y, d, d, 180, 90);
    path.AddArc(r.GetRight() - d, r.Y, d, d, 270, 90);
    path.AddArc(r.GetRight() - d, r.GetBottom() - d, d, d, 0, 90);
    path.AddArc(r.X, r.GetBottom() - d, d, d, 90, 90);
    path.CloseFigure();

    if (fill.GetA() > 0) {
        SolidBrush b(fill);
        g.FillPath(&b, &path);
    }
    if (stroke.GetA() > 0 && strokeWidth > 0) {
        Pen p(stroke, strokeWidth);
        g.DrawPath(&p, &path);
    }
}

// 分子标记：六边形六个节点 + 外圈盾牌，和界面/安装器同一套语言
static void DrawMark(Graphics& g, float cx, float cy, float r, const Color& color, float width) {
    Pen pen(color, width);
    pen.SetLineJoin(LineJoinRound);
    PointF pts[6];
    for (int i = 0; i < 6; ++i) {
        double a = -3.14159265 / 2 + i * 3.14159265 / 3;
        pts[i] = PointF(cx + (float)cos(a) * r * 0.62f, cy + (float)sin(a) * r * 0.62f);
    }
    for (int i = 0; i < 6; ++i) g.DrawLine(&pen, pts[i], pts[(i + 1) % 6]);
    SolidBrush fill(color);
    for (int i = 0; i < 6; ++i) g.FillEllipse(&fill, pts[i].X - width * 1.4f, pts[i].Y - width * 1.4f,
                                              width * 2.8f, width * 2.8f);

    GraphicsPath shield;
    shield.AddLine(cx, cy - r, cx + r * 0.82f, cy - r * 0.62f);
    shield.AddLine(cx + r * 0.82f, cy - r * 0.62f, cx + r * 0.72f, cy + r * 0.34f);
    shield.AddLine(cx + r * 0.72f, cy + r * 0.34f, cx, cy + r);
    shield.AddLine(cx, cy + r, cx - r * 0.72f, cy + r * 0.34f);
    shield.AddLine(cx - r * 0.72f, cy + r * 0.34f, cx - r * 0.82f, cy - r * 0.62f);
    shield.CloseFigure();
    Pen thin(Color(90, color.GetR(), color.GetG(), color.GetB()), width * 0.8f);
    g.DrawPath(&thin, &shield);
}

static void DrawToggle(Graphics& g, RectF r, bool on, bool hover) {
    float h = r.Height;
    float w = h * 1.85f;
    RectF pill(r.GetRight() - w, r.Y, w, h);
    RoundRect(g, pill, h / 2, on ? kAccentSoft : (hover ? kCardHover : C(0x16, 0x22, 0x31)),
              on ? kAccent : kStroke, 1.0f);
    float knob = h - 6;
    float kx = on ? pill.GetRight() - knob - 3 : pill.X + 3;
    SolidBrush b(on ? kAccent : C(0x7A, 0x8D, 0xA2));
    g.FillEllipse(&b, kx, pill.Y + 3, knob, knob);
}

static void DrawCard(Graphics& g, RectF r, bool hover) {
    RoundRect(g, r, 12.0f, hover ? kCardHover : kCard, hover ? C(0x2A, 0x3D, 0x55) : kStroke, 1.0f);
}

static void DrawRing(Graphics& g, RectF box, double progress, bool indeterminate, double spin) {
    float cx = box.X + box.Width / 2, cy = box.Y + box.Height / 2;
    float radius = box.Width / 2 - 6;
    RectF circle(cx - radius, cy - radius, radius * 2, radius * 2);

    Pen track(C(0x1B, 0x2A, 0x3C), 7.0f);
    g.DrawEllipse(&track, circle);

    Pen arc(kAccent, 7.0f);
    arc.SetStartCap(LineCapRound);
    arc.SetEndCap(LineCapRound);
    if (indeterminate) {
        g.DrawArc(&arc, circle, (REAL)spin, 100.0f);
    } else {
        double sweep = progress * 359.9;
        if (sweep > 0.5) g.DrawArc(&arc, circle, -90.0f, (REAL)sweep);
    }

    std::wstring pct = indeterminate ? L"…" : Fmt(L"%d", (int)lround(progress * 100));
    Label(g, pct, g_fNum, kText, RectF(box.X, cy - box.Height * 0.22f, box.Width, box.Height * 0.32f),
             StringAlignmentCenter, StringAlignmentCenter);
    if (!indeterminate) {
        Label(g, L"%", g_fSmall, kFaint,
                 RectF(box.X, cy + box.Height * 0.10f, box.Width, box.Height * 0.2f),
                 StringAlignmentCenter, StringAlignmentCenter);
    }
}

static void DrawCheck(Graphics& g, float cx, float cy, float r) {
    SolidBrush bg(C(0x0E, 0x3B, 0x33));
    g.FillEllipse(&bg, cx - r, cy - r, r * 2, r * 2);
    Pen ring(kOk, 3.0f);
    g.DrawEllipse(&ring, cx - r, cy - r, r * 2, r * 2);
    Pen tick(kOk, 4.0f);
    tick.SetStartCap(LineCapRound);
    tick.SetEndCap(LineCapRound);
    PointF a(cx - r * 0.42f, cy + r * 0.02f);
    PointF b(cx - r * 0.08f, cy + r * 0.36f);
    PointF c(cx + r * 0.46f, cy - r * 0.34f);
    g.DrawLine(&tick, a, b);
    g.DrawLine(&tick, b, c);
}

// ---------------------------------------------------------------- 布局与绘制

static void PaintWindow(HWND hwnd) {
    RECT rc;
    GetClientRect(hwnd, &rc);
    int W = rc.right, H = rc.bottom;
    float s = g_scale;

    HDC hdc = GetDC(hwnd);
    HDC mem = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, W, H);
    HGDIOBJ old = SelectObject(mem, bmp);
    {
        Graphics g(mem);
        g.SetSmoothingMode(SmoothingModeAntiAlias);
        g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
        g.SetPixelOffsetMode(PixelOffsetModeHalf);

        // 背景
        LinearGradientBrush bg(Rect(0, 0, W, H), kBgTop, kBgBottom, LinearGradientModeVertical);
        g.FillRectangle(&bg, 0, 0, W, H);

        UiState ui;
        {
            std::lock_guard<std::mutex> lock(g_mu);
            ui = g_ui;
        }

        // 顶部：标记 + 名字 + 关闭
        float pad = 28 * s;
        DrawMark(g, pad + 11 * s, 30 * s, 11 * s, kAccent, 1.6f * s);
        Label(g, L"C2H6O", g_fBtn, kText, RectF(pad + 30 * s, 18 * s, 200 * s, 24 * s));
        Label(g, L"在线安装", g_fTiny, kFaint, RectF(pad + 30 * s, 38 * s, 200 * s, 18 * s));

        g_lay.close = { (LONG)(W - 46 * s), 14, (LONG)(W - 14 * s), (LONG)(46 * s) };
        {
            Pen p(g_hoverClose ? kText : kFaint, 1.6f * s);
            float cxs = (float)g_lay.close.left + 16 * s, cys = 30 * s;
            g.DrawLine(&p, cxs - 5 * s, cys - 5 * s, cxs + 5 * s, cys + 5 * s);
            g.DrawLine(&p, cxs + 5 * s, cys - 5 * s, cxs - 5 * s, cys + 5 * s);
        }

        float bodyTop = 84 * s;
        Label(g, ui.title, g_fTitle, kText, RectF(pad, bodyTop, W - pad * 2, 40 * s));

        // Ready：组件清单
        if (ui.screen == Screen::Ready || ui.screen == Screen::Error) {
            Label(g, L"用户态终端防护 · 不需要测试模式 · 缺 .NET 运行时会自动补齐", g_fSub, kDim,
                     RectF(pad, bodyTop + 42 * s, W - pad * 2, 24 * s));

            float y = bodyTop + 84 * s;
            float cardH = 66 * s;

            RectF c1(pad, y, W - pad * 2, cardH);
            DrawCard(g, c1, false);
            Label(g, L"核心防护", g_fBody, kText, RectF(c1.X + 18 * s, c1.Y + 12 * s, 200 * s, 22 * s));
            Label(g, L"策略服务 · 查杀引擎 · 控制台 · 规则与签名库", g_fSmall, kDim,
                     RectF(c1.X + 18 * s, c1.Y + 34 * s, c1.Width - 120 * s, 20 * s));
            Label(g, L"必装", g_fTiny, kAccent,
                     RectF(c1.GetRight() - 66 * s, c1.Y + 20 * s, 46 * s, 20 * s),
                     StringAlignmentFar);

            y += cardH + 12 * s;
            RectF c2(pad, y, W - pad * 2, cardH);
            DrawCard(g, c2, g_hoverSandbox);
            Label(g, L"沙箱分析", g_fBody, kText, RectF(c2.X + 18 * s, c2.Y + 12 * s, 200 * s, 22 * s));
            Label(g, L"Sandboxie-Plus · 未知样本实跑观察 · 约 70 MB", g_fSmall, kDim,
                     RectF(c2.X + 18 * s, c2.Y + 34 * s, c2.Width - 120 * s, 20 * s));
            DrawToggle(g, RectF(c2.GetRight() - 80 * s, c2.Y + 18 * s, 60 * s, 26 * s), ui.sandbox,
                       g_hoverSandbox);
            g_lay.optSandbox = { (LONG)c2.X, (LONG)c2.Y, (LONG)c2.GetRight(), (LONG)c2.GetBottom() };

            y += cardH + 12 * s;
            RectF c3(pad, y, W - pad * 2, cardH);
            DrawCard(g, c3, g_hoverDesktop);
            Label(g, L"桌面快捷方式", g_fBody, kText, RectF(c3.X + 18 * s, c3.Y + 12 * s, 200 * s, 22 * s));
            Label(g, L"公共桌面与开始菜单", g_fSmall, kDim,
                     RectF(c3.X + 18 * s, c3.Y + 34 * s, c3.Width - 120 * s, 20 * s));
            DrawToggle(g, RectF(c3.GetRight() - 80 * s, c3.Y + 18 * s, 60 * s, 26 * s), ui.desktop,
                       g_hoverDesktop);
            g_lay.optDesktop = { (LONG)c3.X, (LONG)c3.Y, (LONG)c3.GetRight(), (LONG)c3.GetBottom() };

            // 安装位置（可点选，C 盘满的时候能挪到别的盘）
            RectF pathRow(pad, y + cardH + 6 * s, W - pad * 2, 26 * s);
            if (g_hoverPath && ui.screen == Screen::Ready) DrawCard(g, pathRow, true);
            Label(g, L"安装到  " + g_appDir, g_fTiny, g_hoverPath ? kText : kFaint,
                     RectF(pathRow.X + 8 * s, pathRow.Y + 4 * s, pathRow.Width - 80 * s, 18 * s));
            Label(g, L"更改", g_fTiny, kAccent,
                     RectF(pathRow.GetRight() - 52 * s, pathRow.Y + 4 * s, 44 * s, 18 * s),
                     StringAlignmentFar);
            g_lay.pathPick = { (LONG)pathRow.X, (LONG)pathRow.Y, (LONG)pathRow.GetRight(), (LONG)pathRow.GetBottom() };

            if (ui.screen == Screen::Error) {
                Label(g, ui.error, g_fSmall, kError,
                         RectF(pad, y + cardH + 38 * s, W - pad * 2, 44 * s), StringAlignmentNear,
                         StringAlignmentNear, true);
            }
        } else if (ui.screen == Screen::Working) {
            RectF ring(pad, bodyTop + 66 * s, 132 * s, 132 * s);
            DrawRing(g, ring, ui.progress, ui.indeterminate, ui.spin);

            float tx = pad + 160 * s;
            Label(g, ui.stage, g_fBody, kText, RectF(tx, bodyTop + 86 * s, W - tx - pad, 24 * s));
            Label(g, ui.detail, g_fSmall, kDim, RectF(tx, bodyTop + 112 * s, W - tx - pad, 44 * s),
                     StringAlignmentNear, StringAlignmentNear, true);
            Label(g, L"下载源 c2h6o-antivirus.ccwu.cc · 全部文件按 SHA-256 校验",
                     g_fTiny, kFaint, RectF(tx, bodyTop + 158 * s, W - tx - pad, 36 * s),
                     StringAlignmentNear, StringAlignmentNear, true);
        } else if (ui.screen == Screen::Done) {
            DrawCheck(g, pad + 44 * s, bodyTop + 108 * s, 40 * s);
            Label(g, ui.stage, g_fSub, kText, RectF(pad + 104 * s, bodyTop + 82 * s, W - pad * 2 - 104 * s, 26 * s));
            Label(g, ui.detail, g_fSmall, kDim, RectF(pad + 104 * s, bodyTop + 110 * s, W - pad * 2 - 104 * s, 24 * s));
            Label(g, L"策略服务已注册为开机自启；驱动是可选项，随时可以再装。", g_fTiny, kFaint,
                     RectF(pad + 104 * s, bodyTop + 138 * s, W - pad * 2 - 104 * s, 26 * s));
        }

        // 底部按钮
        float bh = 42 * s, bw = 142 * s;
        float by = H - 26 * s - bh;
        g_lay.primary = { (LONG)(W - pad - bw), (LONG)by, (LONG)(W - pad), (LONG)(by + bh) };

        std::wstring primaryLabel;
        if (ui.screen == Screen::Ready) primaryLabel = L"安装";
        else if (ui.screen == Screen::Working) primaryLabel = L"取消";
        else if (ui.screen == Screen::Done) primaryLabel = L"启动 C2H6O";
        else primaryLabel = L"重试";

        bool primaryEnabled = !(ui.screen == Screen::Working && !ui.canCancel);
        RoundRect(g, RectF((float)g_lay.primary.left, (float)g_lay.primary.top, bw, bh), bh / 2,
                  primaryEnabled ? (g_hoverPrimary ? C(0x67, 0xE8, 0xF9) : kAccent) : C(0x1B, 0x2A, 0x3C),
                  Color(0, 0, 0, 0), 0);
        Label(g, primaryLabel, g_fBtn, primaryEnabled ? kOnAccent : kFaint,
                 RectF((float)g_lay.primary.left, by, bw, bh),
                 StringAlignmentCenter, StringAlignmentCenter);

        if (ui.screen == Screen::Done || ui.screen == Screen::Error) {
            float sw = 96 * s;
            g_lay.secondary = { (LONG)(g_lay.primary.left - sw - 12 * s), (LONG)by,
                                (LONG)(g_lay.primary.left - 12 * s), (LONG)(by + bh) };
            RoundRect(g, RectF((float)g_lay.secondary.left, by, sw, bh), bh / 2,
                      g_hoverSecondary ? kCardHover : Color(0, 0, 0, 0), kStroke, 1.0f);
            Label(g, L"关闭", g_fBtn, kDim,
                     RectF((float)g_lay.secondary.left, by, sw, bh),
                     StringAlignmentCenter, StringAlignmentCenter);
        } else {
            g_lay.secondary = {};
        }

        Label(g, L"v" + g_installerVersion, g_fTiny, C(0x3C, 0x4C, 0x60),
                 RectF(pad, H - 26 * s, 120 * s, 18 * s));
    }
    BitBlt(hdc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(hwnd, hdc);
}

// ---------------------------------------------------------------- 动作

static void StartWork() {
    if (g_busy) return;
    bool sandbox, desktop;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        g_ui.screen = Screen::Working;
        g_ui.title = L"正在安装 C2H6O";
        g_ui.progress = 0.0;
        g_ui.indeterminate = true;
        g_ui.canCancel = true;
        g_ui.error.clear();
        sandbox = g_ui.sandbox;
        desktop = g_ui.desktop;
    }
    g_cancel = false;
    g_busy = true;
    SetTimer(g_hwnd, TIMER_SPIN, 33, nullptr);
    if (g_worker.joinable()) g_worker.join();
    g_worker = std::thread(DownloadWorker, sandbox);
}

static void CancelWork() {
    g_cancel = true;
    if (g_worker.joinable()) g_worker.join();
    g_busy = false;
    KillTimer(g_hwnd, TIMER_SPIN);
    std::lock_guard<std::mutex> lock(g_mu);
    g_ui.screen = Screen::Ready;
    g_ui.title = L"安装 C2H6O";
    g_ui.progress = 0;
    g_ui.indeterminate = false;
    g_ui.stage.clear();
    g_ui.detail.clear();
    PostMessageW(g_hwnd, WM_APP_REDRAW, 0, 0);
}

// 选安装盘：C 盘塞满的机器直接装到别的盘，别跟系统盘抢空间
static void PickInstallDir() {
    BROWSEINFOW bi{};
    bi.hwndOwner = g_hwnd;
    bi.lpszTitle = L"选择安装位置（C 盘空间紧张就换一个盘）";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_USENEWUI;
    LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return;
    wchar_t path[MAX_PATH]{};
    if (SHGetPathFromIDListW(pidl, path)) {
        std::wstring p = path;
        while (!p.empty() && p.back() == L'\\') p.pop_back();
        if (!p.empty()) {
            size_t slash = p.find_last_of(L'\\');
            std::wstring leaf = slash == std::wstring::npos ? p : p.substr(slash + 1);
            std::wstring dir = Lower(leaf) == L"c2h6o" ? p : p + L"\\C2H6O";
            std::lock_guard<std::mutex> lock(g_mu);
            g_appDir = dir;
        }
    }
    CoTaskMemFree(pidl);
    InvalidateRect(g_hwnd, nullptr, FALSE);
}

static void LaunchApp() {    std::wstring gui = g_appDir + L"\\gui\\C2H6O.UI.exe";
    ShellExecuteW(nullptr, L"open", gui.c_str(), nullptr, (g_appDir + L"\\gui").c_str(), SW_SHOWNORMAL);
    PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
}

static void OnPrimary() {
    UiState ui;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        ui = g_ui;
    }
    if (ui.screen == Screen::Working) { CancelWork(); return; }
    if (ui.screen == Screen::Done) { LaunchApp(); return; }
    StartWork();
}

// ---------------------------------------------------------------- 窗口过程

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g_hwnd = hwnd;
        int dpi = 96;
        {
            auto getDpi = (UINT(WINAPI*)(HWND))GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow");
            if (getDpi) dpi = (int)getDpi(hwnd);
        }
        g_scale = dpi / 96.0f;

        BOOL dark = TRUE;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
        int corner = DWMWCP_ROUND;
        DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &corner, sizeof(corner));
        MARGINS margins = { 1, 1, 1, 1 };
        DwmExtendFrameIntoClientArea(hwnd, &margins);

        // 先把窗口摆成 720×540 逻辑像素，再按真实客户区反推缩放。
        // （不同 DPI/虚拟机分辨率下 720×540 可能是 535×400，也可能更大，
        //   所以只信客户区，不信 GetDpiForWindow。）
        g_scale = 1.0f;
        int cw0 = (int)(720 * (dpi / 96.0f)), ch0 = (int)(500 * (dpi / 96.0f));
        int screenW0 = GetSystemMetrics(SM_CXSCREEN), screenH0 = GetSystemMetrics(SM_CYSCREEN);
        SetWindowPos(hwnd, nullptr, (screenW0 - cw0) / 2, (screenH0 - ch0) / 2, cw0, ch0, SWP_NOZORDER);

        RECT cr{};
        GetClientRect(hwnd, &cr);
        if (cr.right > 0) g_scale = cr.right / 720.0f;
        if (g_scale < 0.5f) g_scale = 1.0f;

        g_family = new FontFamily(L"Microsoft YaHei UI");
        if (!g_family->IsAvailable()) {
            delete g_family;
            g_family = new FontFamily(L"Segoe UI");
        }
        auto mk = [](float px, int style) {
            return new Font(g_family, px, style, UnitPixel);
        };
        g_fTitle = mk(25.0f * g_scale, FontStyleRegular);
        g_fSub = mk(13.5f * g_scale, FontStyleRegular);
        g_fBody = mk(15.0f * g_scale, FontStyleBold);
        g_fSmall = mk(12.5f * g_scale, FontStyleRegular);
        g_fTiny = mk(11.0f * g_scale, FontStyleRegular);
        g_fNum = mk(30.0f * g_scale, FontStyleBold);
        g_fBtn = mk(13.5f * g_scale, FontStyleBold);
        return 0;
    }
    case WM_APP_REDRAW:
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_TIMER:
        if (wp == TIMER_AUTO) {
            KillTimer(hwnd, TIMER_AUTO);
            OnPrimary();
            return 0;
        }
        if (wp == TIMER_SPIN) {
            std::lock_guard<std::mutex> lock(g_mu);
            g_ui.spin += 6.0;
            if (g_ui.spin > 360) g_ui.spin -= 360;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        BeginPaint(hwnd, &ps);
        PaintWindow(hwnd);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_MOUSEMOVE: {
        int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
        auto in = [&](const RECT& r) {
            return x >= r.left && x < r.right && y >= r.top && y < r.bottom;
        };
        bool c = in(g_lay.close), p = in(g_lay.primary), s2 = in(g_lay.secondary);
        bool sb = in(g_lay.optSandbox), dk = in(g_lay.optDesktop), pp = in(g_lay.pathPick);
        if (c != g_hoverClose || p != g_hoverPrimary || s2 != g_hoverSecondary ||
            sb != g_hoverSandbox || dk != g_hoverDesktop || pp != g_hoverPath) {
            g_hoverClose = c; g_hoverPrimary = p; g_hoverSecondary = s2;
            g_hoverSandbox = sb; g_hoverDesktop = dk; g_hoverPath = pp;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
        TrackMouseEvent(&tme);
        return 0;
    }
    case WM_MOUSELEAVE:
        g_hoverClose = g_hoverPrimary = g_hoverSecondary = g_hoverSandbox = g_hoverDesktop = g_hoverPath = false;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) {
            POINT pt;
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            RECT rc;
            GetClientRect(hwnd, &rc);
            bool hot = (pt.x >= g_lay.primary.left && pt.x < g_lay.primary.right &&
                        pt.y >= g_lay.primary.top && pt.y < g_lay.primary.bottom) ||
                       (pt.x >= g_lay.close.left && pt.x < g_lay.close.right &&
                        pt.y >= g_lay.close.top && pt.y < g_lay.close.bottom) ||
                       (pt.x >= g_lay.optSandbox.left && pt.x < g_lay.optSandbox.right &&
                        pt.y >= g_lay.optSandbox.top && pt.y < g_lay.optSandbox.bottom) ||
                       (pt.x >= g_lay.optDesktop.left && pt.x < g_lay.optDesktop.right &&
                        pt.y >= g_lay.optDesktop.top && pt.y < g_lay.optDesktop.bottom) ||
                       (pt.x >= g_lay.pathPick.left && pt.x < g_lay.pathPick.right &&
                        pt.y >= g_lay.pathPick.top && pt.y < g_lay.pathPick.bottom);
            SetCursor(LoadCursor(nullptr, hot ? IDC_HAND : IDC_ARROW));
            return TRUE;
        }
        break;
    case WM_LBUTTONDOWN: {
        int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
        // 顶部空白区域拖动窗口
        if (y < 56 * g_scale && x < (int)(g_lay.close.left - 4)) {
            ReleaseCapture();
            SendMessage(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
        }
        return 0;
    }
    case WM_LBUTTONUP: {
        int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
        auto in = [&](const RECT& r) {
            return x >= r.left && x < r.right && y >= r.top && y < r.bottom;
        };
        UiState ui;
        {
            std::lock_guard<std::mutex> lock(g_mu);
            ui = g_ui;
        }
        if (in(g_lay.close)) { PostMessageW(hwnd, WM_CLOSE, 0, 0); return 0; }

        if (ui.screen == Screen::Ready || ui.screen == Screen::Error) {
            if (in(g_lay.pathPick) && ui.screen == Screen::Ready) { PickInstallDir(); return 0; }
            if (in(g_lay.optSandbox)) {
                std::lock_guard<std::mutex> lock(g_mu);
                g_ui.sandbox = !g_ui.sandbox;
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (in(g_lay.optDesktop)) {
                std::lock_guard<std::mutex> lock(g_mu);
                g_ui.desktop = !g_ui.desktop;
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
        }
        if (in(g_lay.primary)) { OnPrimary(); return 0; }
        if (!IsRectEmpty(&g_lay.secondary) && in(g_lay.secondary)) {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
            return 0;
        }
        return 0;
    }
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) {
            UiState ui;
            {
                std::lock_guard<std::mutex> lock(g_mu);
                ui = g_ui;
            }
            if (ui.screen == Screen::Working) CancelWork();
            else PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        return 0;
    case WM_CLOSE:
        if (g_busy) g_cancel = true;
        // 关闭消息有可能是工作线程自己发出来的（提权前那一步），不能 join 自己
        if (g_worker.joinable() && g_worker.get_id() != std::this_thread::get_id())
            g_worker.join();
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, TIMER_SPIN);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// ---------------------------------------------------------------- 入口

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR cmdLine, int) {
    g_inst = inst;
    g_exePath = SelfPath();
    g_cacheDir = LocalAppDataDir() + L"\\C2H6O\\cache";
    g_appDir = ProgramFilesDir() + L"\\C2H6O";

    bool apply = false, sandbox = false, desktop = true, autoStart = false;
    std::wstring cacheArg, appArg;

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
    }
    if (argv) LocalFree(argv);

    if (!cacheArg.empty()) g_cacheDir = cacheArg;
    if (!appArg.empty()) g_appDir = appArg;
    g_ui.sandbox = sandbox;      // 提权后这些都是默认值，得把命令行里的选择带进来
    g_ui.desktop = desktop;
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

    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    GdiplusStartupInput gi;
    GdiplusStartup(&g_gdiToken, &gi, nullptr);

    WNDCLASSEXW wc{ sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.lpszClassName = L"C2H6OOnlineInstaller";
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(101));
    wc.hIconSm = wc.hIcon;
    RegisterClassExW(&wc);

    int w = (int)(720 * 1.0f), h = (int)(500 * 1.0f);
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    HWND hwnd = CreateWindowExW(WS_EX_APPWINDOW, wc.lpszClassName, L"C2H6O 在线安装",
                                WS_POPUP, (sw - w) / 2, (sh - h) / 2, w, h,
                                nullptr, nullptr, inst, nullptr);
    if (!hwnd) return 1;

    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    if (autoStart) SetTimer(hwnd, TIMER_AUTO, 600, nullptr);

    if (apply) {
        // 提权后的第二阶段：文件已经在缓存里，直接装
        std::wstring text;
        std::wstring err = HttpGetText(g_manifestUrl, text);
        if (!err.empty() || !ParseManifest(text, g_manifest, err)) {
            // 网又断了就用刚才下载时存下的那份清单，凭它的 sha256 校验缓存
            std::wstring cached = ReadAllText(g_cacheDir + L"\\manifest.cached.txt");
            err.clear();
            if (cached.empty() || !ParseManifest(cached, g_manifest, err)) {
                Fail(L"清单读取失败：" + (err.empty() ? L"格式错误" : err));
                return 0;
            }
        }
        {
            {
                std::lock_guard<std::mutex> lock(g_mu);
                g_ui.screen = Screen::Working;
                g_ui.title = L"正在安装 C2H6O " + g_manifest.version;
                g_ui.stage = L"准备安装";
                g_ui.progress = 0.0;
                g_ui.indeterminate = false;
                g_ui.canCancel = false;
            }
            g_busy = true;
            g_worker = std::thread([]() { RunApply(g_cacheDir, g_appDir, g_ui.sandbox, g_ui.desktop); });
        }
    }

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (g_worker.joinable()) g_worker.join();
    delete g_fTitle; delete g_fSub; delete g_fBody; delete g_fSmall; delete g_fTiny;
    delete g_fNum; delete g_fBtn; delete g_family;
    GdiplusShutdown(g_gdiToken);
    CoUninitialize();
    return 0;
}
