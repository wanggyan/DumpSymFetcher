#ifdef _WIN32

#include "downloader.h"

#include <windows.h>
#include <winhttp.h>
#include <setupapi.h>

#ifndef WINHTTP_DISABLE_REDIRECTS
#define WINHTTP_DISABLE_REDIRECTS 0x00000002
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <sstream>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace dumpsym {

namespace {

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring w(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], len);
    return w;
}

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string s(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &s[0], len, nullptr, nullptr);
    return s;
}

std::string trim_str(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

std::string url_encode_segment(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            char buf[4];
            std::snprintf(buf, sizeof(buf), "%%%02X", c);
            out.append(buf);
        }
    }
    return out;
}

std::string format_win32_error(DWORD err) {
    wchar_t* msg_buf = nullptr;
    DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    DWORD len = FormatMessageW(flags, nullptr, err, 0, reinterpret_cast<LPWSTR>(&msg_buf), 0, nullptr);
    if (len == 0 && err >= 12000 && err <= 12200) {
        HMODULE hWinHttp = GetModuleHandleW(L"winhttp.dll");
        if (hWinHttp) {
            len = FormatMessageW(
                FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
                hWinHttp, err, 0, reinterpret_cast<LPWSTR>(&msg_buf), 0, nullptr);
        }
    }
    std::string res;
    if (len > 0 && msg_buf) {
        res = trim_str(wide_to_utf8(std::wstring(msg_buf, len)));
        LocalFree(msg_buf);
    } else {
        res = "Win32 error " + std::to_string(err);
    }
    return res;
}

std::wstring normalize_proxy_for_winhttp(const std::string& raw_proxy) {
    std::string p = trim_str(raw_proxy);
    auto lower = p;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (lower.rfind("http://", 0) == 0) {
        p = p.substr(7);
    } else if (lower.rfind("https://", 0) == 0) {
        p = p.substr(8);
    }
    while (!p.empty() && p.back() == '/') {
        p.pop_back();
    }
    return utf8_to_wide(p);
}

std::atomic<uint64_t> g_tmp_counter{0};

std::wstring make_temp_path(const std::wstring& dest_path) {
    uint64_t id = g_tmp_counter.fetch_add(1, std::memory_order_relaxed);
    return dest_path + L".tmp." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(id);
}

bool ensure_parent_dir(const std::wstring& file_path, std::string& err) {
    std::error_code ec;
    fs::path p(file_path);
    if (p.has_parent_path()) {
        fs::create_directories(p.parent_path(), ec);
        if (ec) {
            err = "Failed to create directory: " + ec.message();
            return false;
        }
    }
    return true;
}

bool file_exists_nonempty(const std::wstring& path, uint64_t* out_size = nullptr) {
    WIN32_FILE_ATTRIBUTE_DATA data;
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        return false;
    }
    if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        return false;
    }
    uint64_t sz = (static_cast<uint64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
    if (out_size) *out_size = sz;
    return sz > 0;
}

struct CabExtractContext {
    std::wstring dest_path;
    bool extracted = false;
    DWORD error = NO_ERROR;
};

UINT CALLBACK cab_extract_callback(PVOID context, UINT notification, UINT_PTR param1, UINT_PTR /*param2*/) {
    auto* ctx = static_cast<CabExtractContext*>(context);
    if (notification == SPFILENOTIFY_FILEINCABINET) {
        auto* info = reinterpret_cast<FILE_IN_CABINET_INFO_W*>(param1);
        if (ctx->extracted) {
            return FILEOP_SKIP;
        }
        if (ctx->dest_path.size() >= MAX_PATH) {
            ctx->error = ERROR_FILENAME_EXCED_RANGE;
            return FILEOP_ABORT;
        }
        std::copy_n(ctx->dest_path.c_str(), ctx->dest_path.size() + 1, info->FullTargetName);
        return FILEOP_DOIT;
    }
    if (notification == SPFILENOTIFY_FILEEXTRACTED) {
        auto* fp = reinterpret_cast<FILEPATHS_W*>(param1);
        ctx->error = fp->Win32Error;
        if (fp->Win32Error == NO_ERROR) {
            ctx->extracted = true;
        }
        return NO_ERROR;
    }
    return NO_ERROR;
}

// Decompress a CAB/LZ compressed file (e.g. .pd_, .dl_) or move it if uncompressed.
bool decompress_or_move_file(const std::wstring& src_path,
                             const std::wstring& dest_path,
                             bool expect_compressed,
                             std::string& err) {
    if (!expect_compressed) {
        if (!MoveFileExW(src_path.c_str(), dest_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
            err = "MoveFileExW failed: " + format_win32_error(GetLastError());
            return false;
        }
        return true;
    }

    // Read magic header (first 4 bytes)
    char magic[4] = {0, 0, 0, 0};
    {
        std::ifstream f(fs::path(src_path), std::ios::binary);
        if (!f.is_open()) {
            err = "Failed to open downloaded compressed file";
            return false;
        }
        f.read(magic, 4);
    }

    std::wstring extract_tmp = make_temp_path(dest_path);
    if (extract_tmp.size() >= MAX_PATH) {
        wchar_t sys_tmp[MAX_PATH] = {};
        DWORD n = GetTempPathW(MAX_PATH, sys_tmp);
        if (n > 0 && n < MAX_PATH) {
            uint64_t id = g_tmp_counter.fetch_add(1, std::memory_order_relaxed);
            extract_tmp = std::wstring(sys_tmp, n) + L"dumpsym_" +
                          std::to_wstring(GetCurrentProcessId()) + L"_" +
                          std::to_wstring(id) + L".tmp";
        }
    }

    if (magic[0] == 'M' && magic[1] == 'S' && magic[2] == 'C' && magic[3] == 'F') {
        // Microsoft CAB archive
        CabExtractContext ctx;
        ctx.dest_path = extract_tmp;
        BOOL ok = SetupIterateCabinetW(src_path.c_str(), 0, cab_extract_callback, &ctx);
        if (!ok || !ctx.extracted || ctx.error != NO_ERROR) {
            DWORD e = (ctx.error != NO_ERROR) ? ctx.error : GetLastError();
            DeleteFileW(extract_tmp.c_str());
            err = "CAB extraction failed: " + format_win32_error(e);
            return false;
        }
        if (!MoveFileExW(extract_tmp.c_str(), dest_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
            DWORD e = GetLastError();
            DeleteFileW(extract_tmp.c_str());
            err = "MoveFileExW after CAB extract failed: " + format_win32_error(e);
            return false;
        }
        return true;
    }

    if ((magic[0] == 'S' && magic[1] == 'Z' && magic[2] == 'D' && magic[3] == 'D') ||
        (magic[0] == 'K' && magic[1] == 'W' && magic[2] == 'A' && magic[3] == 'J')) {
        // LZ / KWAJ compressed file
        DWORD rc = SetupDecompressOrCopyFileW(src_path.c_str(), extract_tmp.c_str(), nullptr);
        if (rc != NO_ERROR) {
            DeleteFileW(extract_tmp.c_str());
            err = "LZ decompression failed: " + format_win32_error(rc);
            return false;
        }
        if (!MoveFileExW(extract_tmp.c_str(), dest_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
            DWORD e = GetLastError();
            DeleteFileW(extract_tmp.c_str());
            err = "MoveFileExW after LZ decompress failed: " + format_win32_error(e);
            return false;
        }
        return true;
    }

    // Fallback: file was not actually compressed
    if (!MoveFileExW(src_path.c_str(), dest_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
        err = "MoveFileExW failed: " + format_win32_error(GetLastError());
        return false;
    }
    return true;
}

struct HttpOutcome {
    enum class Kind {
        Success,
        NotFound,
        Skipped,
        TransientError,
        FatalError,
    };
    Kind kind = Kind::FatalError;
    DWORD status_code = 0;
    uint64_t bytes = 0;
    uint64_t resumed_bytes = 0;
    std::string body_text; // Used when download_to_memory == true
    std::string error;
};

struct HttpHeadInfo {
    bool supported = false;
    bool not_found = false;
    bool transient_error = false;
    bool accept_ranges = false;
    uint64_t content_length = 0;
    std::string error;
};

struct WinHttpHandle {
    HINTERNET h = nullptr;
    WinHttpHandle() = default;
    explicit WinHttpHandle(HINTERNET handle) : h(handle) {}
    WinHttpHandle(WinHttpHandle&& other) noexcept : h(other.h) { other.h = nullptr; }
    WinHttpHandle& operator=(WinHttpHandle&& other) noexcept {
        if (this != &other) {
            if (h) WinHttpCloseHandle(h);
            h = other.h;
            other.h = nullptr;
        }
        return *this;
    }
    ~WinHttpHandle() {
        if (h) WinHttpCloseHandle(h);
    }
    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle& operator=(const WinHttpHandle&) = delete;
    operator HINTERNET() const { return h; }
};

struct OpenedHttpResponse {
    WinHttpHandle hConnect;
    WinHttpHandle hRequest;
    DWORD status_code = 0;
    bool transient_error = false;
    std::string error;
};

std::wstring resolve_redirect_location(const std::wstring& base_scheme,
                                       const std::wstring& base_host,
                                       INTERNET_PORT base_port,
                                       const std::wstring& loc) {
    if (loc.rfind(L"http://", 0) == 0 || loc.rfind(L"https://", 0) == 0) {
        return loc;
    }
    if (loc.rfind(L"//", 0) == 0) {
        return base_scheme + L":" + loc;
    }
    std::wstring origin = base_scheme + L"://" + base_host;
    bool is_default_port = (base_scheme == L"https" && base_port == 443) ||
                           (base_scheme == L"http" && base_port == 80);
    if (!is_default_port && base_port != 0) {
        origin += L":" + std::to_wstring(base_port);
    }
    if (!loc.empty() && loc[0] == L'/') {
        return origin + loc;
    }
    return origin + L"/" + loc;
}

// Manually follow HTTP 301/302/303/307/308 redirects so Range headers are ALWAYS
// explicitly re-sent to the redirected CDN/Blob URL (WinHTTP drops/fails Range on
// cross-host automatic redirects such as msdl.microsoft.com -> *.blob.core.windows.net).
bool open_and_send_following_redirects(HINTERNET hSession,
                                       const wchar_t* verb,
                                       const std::string& initial_url,
                                       bool insecure_tls,
                                       const std::wstring& range_header,
                                       OpenedHttpResponse& out_resp) {
    std::wstring cur_url = utf8_to_wide(initial_url);

    for (int hop = 0; hop < 10; ++hop) {
        URL_COMPONENTS uc{};
        uc.dwStructSize = sizeof(uc);
        std::vector<wchar_t> host_buf(512, L'\0');
        std::vector<wchar_t> path_buf(4096, L'\0');
        std::vector<wchar_t> extra_buf(4096, L'\0');
        uc.lpszHostName = host_buf.data();
        uc.dwHostNameLength = static_cast<DWORD>(host_buf.size());
        uc.lpszUrlPath = path_buf.data();
        uc.dwUrlPathLength = static_cast<DWORD>(path_buf.size());
        uc.lpszExtraInfo = extra_buf.data();
        uc.dwExtraInfoLength = static_cast<DWORD>(extra_buf.size());

        if (!WinHttpCrackUrl(cur_url.c_str(), static_cast<DWORD>(cur_url.size()), 0, &uc)) {
            out_resp.transient_error = false;
            out_resp.error = "Invalid URL: " + wide_to_utf8(cur_url);
            return false;
        }

        std::wstring host(uc.lpszHostName, uc.dwHostNameLength);
        std::wstring full_path(uc.lpszUrlPath, uc.dwUrlPathLength);
        if (uc.dwExtraInfoLength > 0) {
            full_path.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
        }
        if (full_path.empty()) full_path = L"/";

        WinHttpHandle hConnect(WinHttpConnect(hSession, host.c_str(), uc.nPort, 0));
        if (!hConnect) {
            out_resp.transient_error = true;
            out_resp.error = "WinHttpConnect failed: " + format_win32_error(GetLastError());
            return false;
        }

        DWORD req_flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        WinHttpHandle hRequest(WinHttpOpenRequest(
            hConnect, verb, full_path.c_str(), nullptr, WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES, req_flags));
        if (!hRequest) {
            out_resp.transient_error = true;
            out_resp.error = "WinHttpOpenRequest failed: " + format_win32_error(GetLastError());
            return false;
        }

        // Handle redirects manually to guarantee Range headers reach the final CDN/Blob host
        DWORD disable_flags = WINHTTP_DISABLE_REDIRECTS;
        WinHttpSetOption(hRequest, WINHTTP_OPTION_DISABLE_FEATURE, &disable_flags, sizeof(disable_flags));

        if (insecure_tls && uc.nScheme == INTERNET_SCHEME_HTTPS) {
            DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                              SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                              SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                              SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
            WinHttpSetOption(hRequest, WINHTTP_OPTION_SECURITY_FLAGS, &sec_flags, sizeof(sec_flags));
        }

        if (!range_header.empty()) {
            WinHttpAddRequestHeaders(hRequest, range_header.c_str(),
                                     static_cast<DWORD>(range_header.size()),
                                     WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
        }

        if (!WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
            out_resp.transient_error = true;
            out_resp.error = "WinHttpSendRequest failed: " + format_win32_error(GetLastError());
            return false;
        }

        if (!WinHttpReceiveResponse(hRequest, nullptr)) {
            out_resp.transient_error = true;
            out_resp.error = "WinHttpReceiveResponse failed: " + format_win32_error(GetLastError());
            return false;
        }

        DWORD status_code = 0;
        DWORD status_size = sizeof(status_code);
        if (!WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                 WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &status_size,
                                 WINHTTP_NO_HEADER_INDEX)) {
            out_resp.transient_error = true;
            out_resp.error = "Failed to query HTTP status code";
            return false;
        }

        if (status_code == 301 || status_code == 302 || status_code == 303 ||
            status_code == 307 || status_code == 308) {
            DWORD loc_bytes = 0;
            WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_LOCATION,
                                WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &loc_bytes,
                                WINHTTP_NO_HEADER_INDEX);
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || loc_bytes == 0) {
                out_resp.transient_error = false;
                out_resp.error = "Redirect response missing Location header";
                return false;
            }
            std::wstring loc_buf(loc_bytes / sizeof(wchar_t), L'\0');
            if (!WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_LOCATION,
                                     WINHTTP_HEADER_NAME_BY_INDEX, &loc_buf[0], &loc_bytes,
                                     WINHTTP_NO_HEADER_INDEX)) {
                out_resp.transient_error = true;
                out_resp.error = "Failed to read Location header";
                return false;
            }
            while (!loc_buf.empty() && loc_buf.back() == L'\0') {
                loc_buf.pop_back();
            }
            std::wstring base_scheme = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? L"https" : L"http";
            cur_url = resolve_redirect_location(base_scheme, host, uc.nPort, loc_buf);
            continue;
        }

        out_resp.hConnect = std::move(hConnect);
        out_resp.hRequest = std::move(hRequest);
        out_resp.status_code = status_code;
        return true;
    }

    out_resp.transient_error = false;
    out_resp.error = "Too many HTTP redirects";
    return false;
}

// Probe file existence, total size, and Range support using "GET" with "Range: bytes=0-0".
// Using GET instead of HEAD avoids 403/405 rejections from proxies/CDN edges that block HEAD,
// and directly verifies HTTP 206 Partial Content + Content-Range support in a single round trip.
HttpHeadInfo http_head_once(HINTERNET hSession,
                            const std::string& url,
                            bool insecure_tls) {
    HttpHeadInfo info;
    OpenedHttpResponse resp;
    if (!open_and_send_following_redirects(hSession, L"GET", url, insecure_tls, L"Range: bytes=0-0", resp)) {
        info.transient_error = resp.transient_error;
        info.error = resp.error;
        return info;
    }

    DWORD status_code = resp.status_code;
    if (status_code == 404 || status_code == 410) {
        info.not_found = true;
        return info;
    }
    if (status_code == 429 || status_code >= 500) {
        info.transient_error = true;
        info.error = "HTTP " + std::to_string(status_code);
        return info;
    }

    if (status_code == 206) {
        // Parse total file size from "Content-Range: bytes 0-0/<total>"
        wchar_t cr_buf[128] = {};
        DWORD cr_size = sizeof(cr_buf);
        if (WinHttpQueryHeaders(resp.hRequest, WINHTTP_QUERY_CONTENT_RANGE,
                                WINHTTP_HEADER_NAME_BY_INDEX, cr_buf, &cr_size,
                                WINHTTP_NO_HEADER_INDEX)) {
            std::string cr = wide_to_utf8(std::wstring(cr_buf));
            size_t slash = cr.find('/');
            if (slash != std::string::npos && slash + 1 < cr.size()) {
                std::string total_str = trim_str(cr.substr(slash + 1));
                if (!total_str.empty() && total_str != "*") {
                    info.content_length = std::strtoull(total_str.c_str(), nullptr, 10);
                }
            }
        }
        // Drain the 1-byte body so WinHTTP keeps the pooled TCP/TLS connection alive
        char drain_buf[16];
        DWORD read_n = 0;
        WinHttpReadData(resp.hRequest, drain_buf, sizeof(drain_buf), &read_n);

        info.supported = (info.content_length > 0);
        info.accept_ranges = info.supported;
        if (!info.supported) {
            info.error = "HTTP 206 missing total length in Content-Range";
        }
        return info;
    }

    if (status_code == 200) {
        // Server ignored Range and returned full resource
        info.supported = true;
        info.accept_ranges = false;
        wchar_t cl_buf[64] = {};
        DWORD cl_size = sizeof(cl_buf);
        if (WinHttpQueryHeaders(resp.hRequest, WINHTTP_QUERY_CONTENT_LENGTH,
                                WINHTTP_HEADER_NAME_BY_INDEX, cl_buf, &cl_size,
                                WINHTTP_NO_HEADER_INDEX)) {
            info.content_length = _wcstoui64(cl_buf, nullptr, 10);
        }
        info.error = "HTTP 200 (server ignored Range)";
        return info;
    }

    info.error = "HTTP " + std::to_string(status_code);
    return info;
}

HttpHeadInfo http_head_with_retries(HINTERNET hSession,
                                    const std::string& url,
                                    bool insecure_tls,
                                    int retries) {
    HttpHeadInfo last;
    for (int attempt = 0; attempt <= retries; ++attempt) {
        if (attempt > 0) {
            int sleep_ms = 500 * (1 << std::min(attempt - 1, 3));
            std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
        }
        last = http_head_once(hSession, url, insecure_tls);
        if (!last.transient_error) {
            return last;
        }
    }
    return last;
}

constexpr uint64_t kRangeOpenEnd = UINT64_MAX;

struct WinFileHandle {
    HANDLE h = INVALID_HANDLE_VALUE;
    WinFileHandle() = default;
    explicit WinFileHandle(HANDLE handle) : h(handle) {}
    WinFileHandle(WinFileHandle&& other) noexcept : h(other.h) { other.h = INVALID_HANDLE_VALUE; }
    WinFileHandle& operator=(WinFileHandle&& other) noexcept {
        if (this != &other) {
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            h = other.h;
            other.h = INVALID_HANDLE_VALUE;
        }
        return *this;
    }
    ~WinFileHandle() {
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    WinFileHandle(const WinFileHandle&) = delete;
    WinFileHandle& operator=(const WinFileHandle&) = delete;
    bool valid() const { return h != INVALID_HANDLE_VALUE; }
    operator HANDLE() const { return h; }
};

HttpOutcome http_get_once(HINTERNET hSession,
                          const std::string& url,
                          const std::wstring& dest_tmp_path,
                          bool to_memory,
                          bool insecure_tls,
                          uint64_t max_file_size,
                          uint64_t range_start,
                          uint64_t range_end,
                          bool append_file,
                          const std::function<void(uint64_t /*delta*/, uint64_t /*total_hint*/, bool /*reset_to_zero*/)>& on_bytes) {
    HttpOutcome out;

    const bool has_range = (range_start > 0 || range_end != kRangeOpenEnd);
    std::wstring range_hdr;
    if (has_range) {
        range_hdr = L"Range: bytes=" + std::to_wstring(range_start) + L"-";
        if (range_end != kRangeOpenEnd) {
            range_hdr += std::to_wstring(range_end);
        }
    }

    OpenedHttpResponse resp;
    if (!open_and_send_following_redirects(hSession, L"GET", url, insecure_tls, range_hdr, resp)) {
        out.kind = resp.transient_error ? HttpOutcome::Kind::TransientError : HttpOutcome::Kind::FatalError;
        out.error = resp.error;
        return out;
    }

    HINTERNET hRequest = resp.hRequest;
    DWORD status_code = resp.status_code;

    out.status_code = status_code;
    if (status_code == 404 || status_code == 410) {
        out.kind = HttpOutcome::Kind::NotFound;
        out.error = "HTTP " + std::to_string(status_code);
        return out;
    }
    if (status_code == 429 || status_code >= 500) {
        out.kind = HttpOutcome::Kind::TransientError;
        out.error = "HTTP " + std::to_string(status_code);
        return out;
    }
    if (status_code != 200 && !(has_range && status_code == 206)) {
        out.kind = HttpOutcome::Kind::FatalError;
        out.error = "HTTP " + std::to_string(status_code);
        return out;
    }

    // If caller requested a closed byte chunk [start..end] and server ignored Range (returned 200),
    // abort early so caller can seamlessly fall back to single-connection download.
    if (range_end != kRangeOpenEnd && status_code != 206) {
        out.kind = HttpOutcome::Kind::FatalError;
        out.error = "Server did not honor Range request (HTTP 200)";
        return out;
    }

    uint64_t content_length = 0;
    const bool actually_appending = (append_file && status_code == 206);
    const bool reset_to_zero = (append_file && status_code == 200);
    if (!to_memory) {
        wchar_t cl_buf[64] = {};
        DWORD cl_size = sizeof(cl_buf);
        if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_CONTENT_LENGTH,
                                WINHTTP_HEADER_NAME_BY_INDEX, cl_buf, &cl_size,
                                WINHTTP_NO_HEADER_INDEX)) {
            content_length = _wcstoui64(cl_buf, nullptr, 10);
        }
        if (!has_range && max_file_size > 0 && content_length > max_file_size) {
            out.kind = HttpOutcome::Kind::Skipped;
            out.bytes = content_length;
            out.error = "Exceeds --max-size limit";
            return out;
        }
        if (on_bytes) {
            on_bytes(0, content_length, reset_to_zero);
        }
    }

    // Use direct Win32 CreateFileW/WriteFile so every 64 KB chunk hits OS file cache immediately
    // (avoiding lost C++ ofstream user-space buffers if interrupted by Ctrl+C during --resume).
    WinFileHandle hFile;
    if (!to_memory) {
        std::string dir_err;
        if (!ensure_parent_dir(dest_tmp_path, dir_err)) {
            out.kind = HttpOutcome::Kind::FatalError;
            out.error = dir_err;
            return out;
        }
        DWORD disp = actually_appending ? OPEN_ALWAYS : CREATE_ALWAYS;
        hFile = WinFileHandle(CreateFileW(
            dest_tmp_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
            disp, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!hFile.valid()) {
            out.kind = HttpOutcome::Kind::FatalError;
            out.error = "Failed to open file for writing: " + format_win32_error(GetLastError());
            return out;
        }
        if (actually_appending) {
            LARGE_INTEGER zero{};
            if (!SetFilePointerEx(hFile, zero, nullptr, FILE_END)) {
                out.kind = HttpOutcome::Kind::FatalError;
                out.error = "SetFilePointerEx(FILE_END) failed: " + format_win32_error(GetLastError());
                return out;
            }
        }
    }

    std::vector<char> buf(64 * 1024);
    uint64_t total_bytes = 0;
    while (true) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &avail)) {
            out.kind = HttpOutcome::Kind::TransientError;
            out.error = "WinHttpQueryDataAvailable failed: " + format_win32_error(GetLastError());
            return out;
        }
        if (avail == 0) {
            break;
        }
        DWORD to_read = std::min<DWORD>(avail, static_cast<DWORD>(buf.size()));
        DWORD bytes_read = 0;
        if (!WinHttpReadData(hRequest, buf.data(), to_read, &bytes_read)) {
            out.kind = HttpOutcome::Kind::TransientError;
            out.error = "WinHttpReadData failed: " + format_win32_error(GetLastError());
            return out;
        }
        if (bytes_read == 0) {
            break;
        }
        if (to_memory) {
            if (total_bytes + bytes_read <= 64 * 1024) {
                out.body_text.append(buf.data(), bytes_read);
            }
        } else {
            DWORD remaining = bytes_read;
            const char* ptr = buf.data();
            while (remaining > 0) {
                DWORD written = 0;
                if (!WriteFile(hFile, ptr, remaining, &written, nullptr) || written == 0) {
                    out.kind = HttpOutcome::Kind::FatalError;
                    out.error = "WriteFile failed: " + format_win32_error(GetLastError());
                    return out;
                }
                ptr += written;
                remaining -= written;
            }
        }
        total_bytes += bytes_read;
        if (!to_memory && on_bytes) {
            on_bytes(bytes_read, content_length, false);
        }
    }

    out.kind = HttpOutcome::Kind::Success;
    out.bytes = total_bytes;
    return out;
}

HttpOutcome http_get_with_retries(HINTERNET hSession,
                                  const std::string& url,
                                  const std::wstring& dest_tmp_path,
                                  bool to_memory,
                                  bool insecure_tls,
                                  int retries,
                                  uint64_t max_file_size,
                                  const ProgressCallback& progress_cb) {
    HttpOutcome last;
    for (int attempt = 0; attempt <= retries; ++attempt) {
        if (attempt > 0) {
            int sleep_ms = 500 * (1 << std::min(attempt - 1, 3));
            std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
        }
        uint64_t downloaded = 0;
        auto on_bytes = [&](uint64_t delta, uint64_t total_hint, bool reset_to_zero) {
            if (reset_to_zero) downloaded = 0;
            downloaded += delta;
            if (progress_cb) {
                progress_cb({downloaded, total_hint, 1, reset_to_zero});
            }
        };
        last = http_get_once(hSession, url, dest_tmp_path, to_memory, insecure_tls,
                             max_file_size, 0, kRangeOpenEnd, false,
                             progress_cb ? std::function<void(uint64_t, uint64_t, bool)>(on_bytes)
                                         : std::function<void(uint64_t, uint64_t, bool)>());
        if (last.kind != HttpOutcome::Kind::TransientError) {
            return last;
        }
        if (!to_memory && !dest_tmp_path.empty()) {
            DeleteFileW(dest_tmp_path.c_str());
        }
    }
    return last;
}

uint64_t get_file_size_or_zero(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA data;
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        return 0;
    }
    if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        return 0;
    }
    return (static_cast<uint64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
}

bool read_meta_text(const std::wstring& meta_path, std::string& out) {
    std::ifstream f(fs::path(meta_path), std::ios::binary);
    if (!f.is_open()) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    out = trim_str(ss.str());
    return !out.empty();
}

void write_meta_text(const std::wstring& meta_path, const std::string& content) {
    std::ofstream f(fs::path(meta_path), std::ios::binary | std::ios::trunc);
    if (f.is_open()) {
        f << content;
    }
}

HttpOutcome http_download_chunked(HINTERNET hSession,
                                  const std::string& url,
                                  const std::wstring& dest_path,
                                  const std::wstring& out_tmp_path,
                                  uint64_t content_length,
                                  int requested_chunks,
                                  bool insecure_tls,
                                  int retries,
                                  bool resume,
                                  const ProgressCallback& progress_cb,
                                  bool& out_range_rejected) {
    out_range_rejected = false;
    HttpOutcome res;

    std::wstring part_prefix = resume ? (dest_path + L".dpart") : make_temp_path(dest_path);
    std::wstring meta_path = part_prefix + L".meta";
    std::wstring prefix_path = part_prefix + L".prefix";
    uint64_t base_offset = 0;

    // Cap chunks so each chunk is at least 1 MB and at most 16 concurrent sub-connections per file
    auto compute_chunks = [&](uint64_t bytes_to_split) -> int {
        int max_by_size = static_cast<int>(std::min<uint64_t>(bytes_to_split / (1024ULL * 1024ULL), 16ULL));
        return std::max(1, std::min(std::min(requested_chunks, 16), max_by_size));
    };

    int num_chunks = compute_chunks(content_length);

    if (resume) {
        std::string cur_meta;
        uint64_t saved_len = 0;
        int saved_chunks = 0;
        uint64_t saved_base = 0;
        bool valid_saved = false;
        if (read_meta_text(meta_path, cur_meta)) {
            std::istringstream iss(cur_meta);
            if ((iss >> saved_len >> saved_chunks) &&
                saved_len == content_length &&
                saved_chunks >= 2 && saved_chunks <= 16) {
                if (!(iss >> saved_base)) {
                    saved_base = 0;
                }
                if (saved_base == 0 ||
                    (saved_base < content_length && get_file_size_or_zero(prefix_path) == saved_base)) {
                    // Preserve previously downloaded chunks even if user changed --chunks count
                    num_chunks = saved_chunks;
                    base_offset = saved_base;
                    valid_saved = true;
                }
            }
        }

        // If no valid .dpart exists yet, check if an existing single-connection .part can be upgraded
        // to multi-chunk download for the remaining tail without losing already-downloaded bytes.
        if (!valid_saved) {
            for (int i = 0; i < 16; ++i) {
                DeleteFileW((part_prefix + L"." + std::to_wstring(i)).c_str());
            }
            DeleteFileW(prefix_path.c_str());

            std::string single_meta;
            std::wstring single_part = dest_path + L".part";
            std::wstring single_meta_path = dest_path + L".part.meta";
            if (read_meta_text(single_meta_path, single_meta) &&
                single_meta == std::to_string(content_length)) {
                uint64_t existing = get_file_size_or_zero(single_part);
                if (existing > 0 && existing < content_length) {
                    if ((content_length - existing) < 2ULL * 1024ULL * 1024ULL) {
                        // Almost finished (< 2 MB left): let single-connection resume finish it cleanly
                        out_range_rejected = true;
                        return res;
                    }
                    if (MoveFileExW(single_part.c_str(), prefix_path.c_str(),
                                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
                        DeleteFileW(single_meta_path.c_str());
                        base_offset = existing;
                        num_chunks = compute_chunks(content_length - base_offset);
                    }
                }
            }

            if (num_chunks <= 1) {
                if (base_offset > 0) {
                    MoveFileExW(prefix_path.c_str(), single_part.c_str(),
                                MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED);
                    write_meta_text(single_meta_path, std::to_string(content_length));
                }
                out_range_rejected = true;
                return res;
            }

            std::string dir_err;
            if (!ensure_parent_dir(meta_path, dir_err)) {
                res.kind = HttpOutcome::Kind::FatalError;
                res.error = dir_err;
                return res;
            }
            write_meta_text(meta_path,
                            std::to_string(content_length) + " " +
                            std::to_string(num_chunks) + " " +
                            std::to_string(base_offset));
        }
    } else if (num_chunks <= 1) {
        out_range_rejected = true;
        return res;
    }

    std::string chunk_dir_err;
    if (!ensure_parent_dir(out_tmp_path, chunk_dir_err)) {
        res.kind = HttpOutcome::Kind::FatalError;
        res.error = chunk_dir_err;
        return res;
    }

    struct ChunkSpec {
        uint64_t start = 0;
        uint64_t end = 0;
        std::wstring path;
        HttpOutcome outcome;
    };

    std::vector<ChunkSpec> specs(static_cast<size_t>(num_chunks));
    uint64_t remaining_bytes = content_length - base_offset;
    uint64_t chunk_size = remaining_bytes / static_cast<uint64_t>(num_chunks);
    uint64_t initial_bytes = base_offset;

    for (int i = 0; i < num_chunks; ++i) {
        uint64_t s = base_offset + static_cast<uint64_t>(i) * chunk_size;
        uint64_t e = (i == num_chunks - 1) ? (content_length - 1) : (s + chunk_size - 1);
        specs[static_cast<size_t>(i)].start = s;
        specs[static_cast<size_t>(i)].end = e;
        specs[static_cast<size_t>(i)].path = part_prefix + L"." + std::to_wstring(i);

        if (resume) {
            uint64_t existing = get_file_size_or_zero(specs[static_cast<size_t>(i)].path);
            uint64_t expected_len = e - s + 1;
            if (existing > expected_len) {
                DeleteFileW(specs[static_cast<size_t>(i)].path.c_str());
                existing = 0;
            }
            initial_bytes += existing;
        }
    }

    std::atomic<uint64_t> total_downloaded{initial_bytes};
    std::atomic<bool> abort_flag{false};
    std::atomic<bool> range_rejected_flag{false};

    if (progress_cb) {
        progress_cb({initial_bytes, content_length, num_chunks});
    }

    auto run_chunk = [&](int idx) {
        ChunkSpec& spec = specs[static_cast<size_t>(idx)];
        const uint64_t expected_len = spec.end - spec.start + 1;

        for (int attempt = 0; attempt <= retries; ++attempt) {
            if (abort_flag.load(std::memory_order_relaxed)) {
                spec.outcome.kind = HttpOutcome::Kind::FatalError;
                spec.outcome.error = "Aborted";
                return;
            }
            if (attempt > 0) {
                int sleep_ms = 500 * (1 << std::min(attempt - 1, 3));
                std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
            }

            uint64_t cur_len = resume ? get_file_size_or_zero(spec.path) : 0;
            if (cur_len == expected_len) {
                spec.outcome.kind = HttpOutcome::Kind::Success;
                spec.outcome.bytes = expected_len;
                return;
            }
            if (cur_len > expected_len) {
                DeleteFileW(spec.path.c_str());
                cur_len = 0;
            }

            uint64_t req_start = spec.start + cur_len;
            bool append = (cur_len > 0);

            auto on_bytes = [&](uint64_t delta, uint64_t /*hint*/, bool /*reset*/) {
                if (delta > 0) {
                    uint64_t now_done = total_downloaded.fetch_add(delta, std::memory_order_relaxed) + delta;
                    if (progress_cb) {
                        progress_cb({std::min(now_done, content_length), content_length, num_chunks});
                    }
                }
            };

            HttpOutcome ho = http_get_once(
                hSession, url, spec.path, false, insecure_tls, 0,
                req_start, spec.end, append, on_bytes);

            if (ho.status_code == 200) {
                range_rejected_flag.store(true, std::memory_order_relaxed);
                abort_flag.store(true, std::memory_order_relaxed);
                spec.outcome = ho;
                return;
            }

            if (ho.kind == HttpOutcome::Kind::Success) {
                uint64_t actual = get_file_size_or_zero(spec.path);
                if (actual == expected_len) {
                    spec.outcome = ho;
                    return;
                }
                ho.kind = HttpOutcome::Kind::TransientError;
                ho.error = "Incomplete chunk (" + std::to_string(actual) + "/" + std::to_string(expected_len) + ")";
            }

            spec.outcome = ho;
            if (ho.kind != HttpOutcome::Kind::TransientError) {
                abort_flag.store(true, std::memory_order_relaxed);
                return;
            }
            if (!resume) {
                uint64_t failed_len = get_file_size_or_zero(spec.path);
                if (failed_len > 0) {
                    uint64_t prev = total_downloaded.load(std::memory_order_relaxed);
                    while (prev >= failed_len &&
                           !total_downloaded.compare_exchange_weak(prev, prev - failed_len)) {
                    }
                }
                DeleteFileW(spec.path.c_str());
            }
        }
        abort_flag.store(true, std::memory_order_relaxed);
    };

    std::vector<std::thread> workers;
    workers.reserve(static_cast<size_t>(num_chunks - 1));
    for (int i = 1; i < num_chunks; ++i) {
        workers.emplace_back(run_chunk, i);
    }
    run_chunk(0);
    for (auto& t : workers) {
        if (t.joinable()) t.join();
    }

    auto cleanup_parts = [&]() {
        for (const auto& sp : specs) {
            DeleteFileW(sp.path.c_str());
        }
        DeleteFileW(prefix_path.c_str());
        DeleteFileW(meta_path.c_str());
    };

    if (range_rejected_flag.load()) {
        if (resume && base_offset > 0) {
            MoveFileExW(prefix_path.c_str(), (dest_path + L".part").c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED);
            write_meta_text(dest_path + L".part.meta", std::to_string(content_length));
        }
        cleanup_parts();
        out_range_rejected = true;
        return res;
    }

    for (const auto& sp : specs) {
        if (sp.outcome.kind != HttpOutcome::Kind::Success) {
            if (!resume) {
                cleanup_parts();
            }
            return sp.outcome;
        }
    }

    // Assemble optional prefix + chunks sequentially into out_tmp_path
    {
        std::ofstream ofs(fs::path(out_tmp_path), std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            if (!resume) cleanup_parts();
            res.kind = HttpOutcome::Kind::FatalError;
            res.error = "Failed to open output file for chunk assembly";
            return res;
        }
        std::vector<char> copy_buf(256 * 1024);
        uint64_t written = 0;
        auto append_file_to_out = [&](const std::wstring& src) -> bool {
            std::ifstream ifs(fs::path(src), std::ios::binary);
            if (!ifs.is_open()) {
                return false;
            }
            while (ifs) {
                ifs.read(copy_buf.data(), static_cast<std::streamsize>(copy_buf.size()));
                std::streamsize n = ifs.gcount();
                if (n > 0) {
                    ofs.write(copy_buf.data(), n);
                    if (!ofs.good()) {
                        return false;
                    }
                    written += static_cast<uint64_t>(n);
                }
            }
            return true;
        };

        if (base_offset > 0 && !append_file_to_out(prefix_path)) {
            ofs.close();
            DeleteFileW(out_tmp_path.c_str());
            res.kind = HttpOutcome::Kind::FatalError;
            res.error = "Failed to copy resumed prefix during chunk assembly";
            return res;
        }
        for (const auto& sp : specs) {
            if (!append_file_to_out(sp.path)) {
                ofs.close();
                DeleteFileW(out_tmp_path.c_str());
                res.kind = HttpOutcome::Kind::FatalError;
                res.error = "Failed to read/write chunk file during assembly";
                return res;
            }
        }
        ofs.close();
        if (!ofs.good() || written != content_length) {
            DeleteFileW(out_tmp_path.c_str());
            res.kind = HttpOutcome::Kind::FatalError;
            res.error = "Chunk assembly size mismatch";
            return res;
        }
    }

    cleanup_parts();
    // Clean up any leftover single-connection partial files
    DeleteFileW((dest_path + L".part").c_str());
    DeleteFileW((dest_path + L".part.meta").c_str());
    res.kind = HttpOutcome::Kind::Success;
    res.bytes = content_length;
    res.resumed_bytes = initial_bytes;
    return res;
}

HttpOutcome http_download_resumable_single(HINTERNET hSession,
                                           const std::string& url,
                                           const std::wstring& dest_path,
                                           const std::wstring& out_tmp_path,
                                           uint64_t content_length,
                                           bool insecure_tls,
                                           int retries,
                                           const ProgressCallback& progress_cb) {
    std::wstring part_path = dest_path + L".part";
    std::wstring meta_path = dest_path + L".part.meta";
    std::string expected_meta = std::to_string(content_length);

    std::string cur_meta;
    if (!read_meta_text(meta_path, cur_meta) || cur_meta != expected_meta) {
        std::string dir_err;
        if (!ensure_parent_dir(meta_path, dir_err)) {
            HttpOutcome err_out;
            err_out.kind = HttpOutcome::Kind::FatalError;
            err_out.error = dir_err;
            return err_out;
        }
        DeleteFileW(part_path.c_str());
        write_meta_text(meta_path, expected_meta);
    }

    uint64_t initial_existing = get_file_size_or_zero(part_path);
    if (initial_existing > content_length) {
        DeleteFileW(part_path.c_str());
        initial_existing = 0;
    }

    HttpOutcome last;
    uint64_t effective_resumed = initial_existing;

    for (int attempt = 0; attempt <= retries; ++attempt) {
        if (attempt > 0) {
            int sleep_ms = 500 * (1 << std::min(attempt - 1, 3));
            std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
        }

        uint64_t existing = get_file_size_or_zero(part_path);
        if (existing > content_length) {
            DeleteFileW(part_path.c_str());
            existing = 0;
            effective_resumed = 0;
        }
        if (existing == content_length && content_length > 0) {
            if (MoveFileExW(part_path.c_str(), out_tmp_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
                DeleteFileW(meta_path.c_str());
                last.kind = HttpOutcome::Kind::Success;
                last.bytes = content_length;
                last.resumed_bytes = effective_resumed;
                return last;
            }
        }

        uint64_t downloaded = existing;
        if (progress_cb) {
            progress_cb({existing, content_length});
        }
        auto on_bytes = [&](uint64_t delta, uint64_t /*hint*/, bool reset_to_zero) {
            if (reset_to_zero) {
                downloaded = 0;
                effective_resumed = 0;
            }
            downloaded += delta;
            if (progress_cb) {
                progress_cb({std::min(downloaded, content_length), content_length, 1, reset_to_zero});
            }
        };

        last = http_get_once(hSession, url, part_path, false, insecure_tls, 0,
                             existing, kRangeOpenEnd, existing > 0, on_bytes);
        if (last.kind == HttpOutcome::Kind::Success) {
            uint64_t actual = get_file_size_or_zero(part_path);
            if (actual == content_length) {
                if (!MoveFileExW(part_path.c_str(), out_tmp_path.c_str(),
                                 MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
                    last.kind = HttpOutcome::Kind::FatalError;
                    last.error = "MoveFileExW failed on resumed file";
                    return last;
                }
                DeleteFileW(meta_path.c_str());
                last.bytes = content_length;
                last.resumed_bytes = effective_resumed;
                return last;
            }
            last.kind = HttpOutcome::Kind::TransientError;
            last.error = "Incomplete transfer (" + std::to_string(actual) + "/" + std::to_string(content_length) + ")";
        } else if (last.kind != HttpOutcome::Kind::TransientError) {
            return last;
        }
    }
    return last;
}

HttpOutcome http_download_smart(HINTERNET hSession,
                                const std::string& url,
                                const std::wstring& dest_path,
                                const std::wstring& out_tmp_path,
                                const DownloaderConfig& cfg,
                                const ProgressCallback& progress_cb) {
    // Default fast path: no HEAD probe overhead when chunks==1, !resume, and max_file_size==0
    if (cfg.chunks <= 1 && !cfg.resume && cfg.max_file_size == 0) {
        return http_get_with_retries(hSession, url, out_tmp_path, false,
                                     cfg.insecure_tls, cfg.retries, 0, progress_cb);
    }

    HttpHeadInfo head = http_head_with_retries(hSession, url, cfg.insecure_tls, cfg.retries);
    if (head.not_found) {
        HttpOutcome nf;
        nf.kind = HttpOutcome::Kind::NotFound;
        nf.status_code = 404;
        nf.error = "HTTP 404";
        return nf;
    }
    if (head.transient_error) {
        HttpOutcome te;
        te.kind = HttpOutcome::Kind::TransientError;
        te.error = head.error.empty() ? "HEAD probe transient error" : head.error;
        return te;
    }

    if (cfg.verbose && cfg.log_fn) {
        cfg.log_fn("  [PROBE] supported=" + std::string(head.supported ? "1" : "0") +
                   " len=" + std::to_string(head.content_length) +
                   " accept_ranges=" + std::string(head.accept_ranges ? "1" : "0") +
                   (head.error.empty() ? "" : (" info=" + head.error)));
    }

    if (head.supported) {
        if (cfg.max_file_size > 0 && head.content_length > cfg.max_file_size) {
            HttpOutcome sk;
            sk.kind = HttpOutcome::Kind::Skipped;
            sk.bytes = head.content_length;
            sk.error = "Exceeds --max-size limit";
            return sk;
        }

        // If --resume is enabled and an existing chunked .dpart.meta matches this file,
        // automatically resume those chunks even if --chunks was omitted on the second run.
        bool has_matching_dpart = false;
        int saved_dpart_chunks = 0;
        if (cfg.resume && head.accept_ranges && head.content_length > 0) {
            std::string dmeta;
            uint64_t saved_len = 0;
            if (read_meta_text(dest_path + L".dpart.meta", dmeta)) {
                std::istringstream iss(dmeta);
                if ((iss >> saved_len >> saved_dpart_chunks) &&
                    saved_len == head.content_length &&
                    saved_dpart_chunks >= 2 && saved_dpart_chunks <= 16) {
                    has_matching_dpart = true;
                }
            }
        }

        // If --chunks > 1 is requested on a large file (even if an older single-connection .part
        // already exists on disk), http_download_chunked preserves the .part as a prefix and splits
        // the remaining tail across parallel chunks so large resumed files still get full speedup!
        if ((has_matching_dpart || (cfg.chunks > 1 && head.content_length >= cfg.chunk_threshold)) &&
            head.accept_ranges) {
            bool range_rejected = false;
            int effective_chunks = has_matching_dpart ? saved_dpart_chunks : cfg.chunks;
            if (cfg.verbose && cfg.log_fn) {
                cfg.log_fn("  [CHUNKED " + std::to_string(effective_chunks) + "x] " + url +
                           " (" + std::to_string(head.content_length) + " bytes)");
            }
            HttpOutcome ch = http_download_chunked(
                hSession, url, dest_path, out_tmp_path, head.content_length,
                effective_chunks, cfg.insecure_tls, cfg.retries, cfg.resume,
                progress_cb, range_rejected);
            if (!range_rejected) {
                return ch;
            }
            if (cfg.verbose && cfg.log_fn) {
                cfg.log_fn("  [FALLBACK] Server rejected Range (HTTP 200), falling back to single connection");
            }
            // Fall through to single-connection if server rejected Range
        }

        if (cfg.resume && head.accept_ranges && head.content_length > 0) {
            if (cfg.verbose && cfg.log_fn) {
                cfg.log_fn("  [RESUME] " + url + " (" + std::to_string(head.content_length) + " bytes)");
            }
            return http_download_resumable_single(
                hSession, url, dest_path, out_tmp_path, head.content_length,
                cfg.insecure_tls, cfg.retries, progress_cb);
        }
    }

    return http_get_with_retries(hSession, url, out_tmp_path, false,
                                 cfg.insecure_tls, cfg.retries, cfg.max_file_size, progress_cb);
}

std::string parse_file_ptr_content(const std::string& raw) {
    std::string s = trim_str(raw);
    if (s.size() >= 5) {
        std::string prefix = s.substr(0, 5);
        for (char& c : prefix) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        if (prefix == "PATH:") {
            s = trim_str(s.substr(5));
        }
    }
    // Stop at first newline if multiline
    size_t nl = s.find_first_of("\r\n");
    if (nl != std::string::npos) {
        s = trim_str(s.substr(0, nl));
    }
    return s;
}

DWORD CALLBACK local_copy_progress_routine(
    LARGE_INTEGER total_file_size,
    LARGE_INTEGER total_bytes_transferred,
    LARGE_INTEGER /*stream_size*/,
    LARGE_INTEGER /*stream_bytes_transferred*/,
    DWORD /*stream_number*/,
    DWORD /*callback_reason*/,
    HANDLE /*source_file*/,
    HANDLE /*dest_file*/,
    LPVOID data) {
    const auto* cb = static_cast<const ProgressCallback*>(data);
    if (cb && *cb) {
        (*cb)({static_cast<uint64_t>(std::max<LONGLONG>(0, total_bytes_transferred.QuadPart)),
               static_cast<uint64_t>(std::max<LONGLONG>(0, total_file_size.QuadPart))});
    }
    return PROGRESS_CONTINUE;
}

bool copy_local_symbol(const std::wstring& src_file,
                       const std::wstring& dest_file,
                       bool compressed,
                       uint64_t& out_bytes,
                       std::string& err,
                       const ProgressCallback& progress_cb) {
    if (!file_exists_nonempty(src_file)) {
        return false;
    }
    if (!ensure_parent_dir(dest_file, err)) {
        return false;
    }
    std::wstring tmp = make_temp_path(dest_file);
    BOOL cancel = FALSE;
    LPPROGRESS_ROUTINE routine = progress_cb ? local_copy_progress_routine : nullptr;
    LPVOID cb_ptr = progress_cb ? const_cast<ProgressCallback*>(&progress_cb) : nullptr;
    if (!CopyFileExW(src_file.c_str(), tmp.c_str(), routine, cb_ptr, &cancel, 0)) {
        err = "CopyFileExW failed: " + format_win32_error(GetLastError());
        return false;
    }
    if (!decompress_or_move_file(tmp, dest_file, compressed, err)) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    DeleteFileW(tmp.c_str());
    file_exists_nonempty(dest_file, &out_bytes);
    return true;
}

} // namespace

struct SymbolDownloader::Impl {
    HINTERNET hSession = nullptr;
};

SymbolDownloader::SymbolDownloader(DownloaderConfig config)
    : config_(std::move(config)), impl_(new Impl()) {}

SymbolDownloader::~SymbolDownloader() {
    if (impl_) {
        if (impl_->hSession) {
            WinHttpCloseHandle(impl_->hSession);
        }
        delete impl_;
        impl_ = nullptr;
    }
}

bool SymbolDownloader::init(std::string& error_msg) {
    // Ensure output directory exists
    std::error_code ec;
    fs::path out_dir(utf8_to_wide(config_.output_dir));
    fs::create_directories(out_dir, ec);
    if (ec) {
        error_msg = "Failed to create output directory '" + config_.output_dir + "': " + ec.message();
        return false;
    }

    // Create pingme.txt marker for SymStore layout so WinDbg/VS recognizes it as a symbol store
    if (!config_.flat_layout) {
        fs::path pingme = out_dir / L"pingme.txt";
        if (!fs::exists(pingme, ec)) {
            std::ofstream f(pingme, std::ios::binary);
            if (f.is_open()) {
                f << "SymStore cache created by DumpSymFetcher\r\n";
            }
        }
    }

    // Open WinHTTP session (shared safely across worker threads)
    constexpr wchar_t kUserAgent[] = L"Microsoft-Symbol-Server/10.0.10036.206";
    if (!config_.proxy.empty()) {
        std::wstring wproxy = normalize_proxy_for_winhttp(config_.proxy);
        impl_->hSession = WinHttpOpen(
            kUserAgent, WINHTTP_ACCESS_TYPE_NAMED_PROXY,
            wproxy.c_str(), WINHTTP_NO_PROXY_BYPASS, 0);
    } else {
#ifdef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
        impl_->hSession = WinHttpOpen(
            kUserAgent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
#endif
        if (!impl_->hSession) {
            impl_->hSession = WinHttpOpen(
                kUserAgent, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        }
    }

    if (!impl_->hSession) {
        error_msg = "WinHttpOpen failed: " + format_win32_error(GetLastError());
        return false;
    }

    int timeout_ms = std::max(1, config_.timeout_sec) * 1000;
    WinHttpSetTimeouts(impl_->hSession, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

    // Ensure high per-server connection concurrency for --chunks multi-connection downloads
    DWORD max_conns = 64;
    WinHttpSetOption(impl_->hSession, WINHTTP_OPTION_MAX_CONNS_PER_SERVER, &max_conns, sizeof(max_conns));

    return true;
}

std::string SymbolDownloader::resolve_dest_path(const FetchTask& task) const {
    fs::path base(utf8_to_wide(config_.output_dir));
    fs::path dest;
    if (config_.flat_layout) {
        dest = base / utf8_to_wide(task.filename);
    } else {
        dest = base / utf8_to_wide(task.filename) / utf8_to_wide(task.id) / utf8_to_wide(task.filename);
    }
    return wide_to_utf8(dest.wstring());
}

FetchResult SymbolDownloader::fetch(const FetchTask& task, ProgressCallback progress_cb) const {
    auto fetch_start = std::chrono::steady_clock::now();
    FetchResult res;
    res.task = task;
    res.local_path = resolve_dest_path(task);
    std::wstring wdest = utf8_to_wide(res.local_path);

    auto finish_time = [&]() {
        res.elapsed_sec = std::chrono::duration<double>(
                              std::chrono::steady_clock::now() - fetch_start)
                              .count();
    };

    auto log = [this](const std::string& msg) {
        if (config_.verbose && config_.log_fn) {
            config_.log_fn(msg);
        }
    };

    // Check existing local cache
    uint64_t existing_size = 0;
    if (!config_.force && file_exists_nonempty(wdest, &existing_size)) {
        res.status = FetchStatus::Cached;
        res.bytes = existing_size;
        res.source_used = "local-cache";
        return res;
    }

    std::string compressed_name = make_compressed_filename(task.filename);
    std::string last_error;
    bool had_transport_error = false;

    for (const auto& src : config_.sources) {
        if (src.kind == SymbolSourceKind::LocalOrUnc) {
            fs::path root(utf8_to_wide(src.location));
            std::error_code ec;
            bool is_tier2 = fs::exists(root / L"index2.txt", ec);

            std::vector<fs::path> candidate_dirs;
            if (is_tier2 && task.filename.size() >= 2) {
                candidate_dirs.push_back(root / utf8_to_wide(task.filename.substr(0, 2)) /
                                         utf8_to_wide(task.filename) / utf8_to_wide(task.id));
            }
            candidate_dirs.push_back(root / utf8_to_wide(task.filename) / utf8_to_wide(task.id));

            for (const auto& dir : candidate_dirs) {
                std::string copy_err;
                uint64_t bytes = 0;

                // 1. Direct uncompressed file
                fs::path direct = dir / utf8_to_wide(task.filename);
                if (file_exists_nonempty(direct.wstring())) {
                    // Skip self-copy if source == dest
                    if (fs::equivalent(direct, fs::path(wdest), ec)) {
                        file_exists_nonempty(wdest, &bytes);
                        res.status = FetchStatus::Cached;
                        res.bytes = bytes;
                        res.source_used = src.location;
                        return res;
                    }
                    log("  [TRY LOCAL] " + wide_to_utf8(direct.wstring()));
                    if (copy_local_symbol(direct.wstring(), wdest, false, bytes, copy_err, progress_cb)) {
                        res.status = FetchStatus::Downloaded;
                        res.bytes = bytes;
                        res.source_used = src.location;
                        finish_time();
                        return res;
                    }
                    last_error = copy_err;
                    had_transport_error = true;
                }

                // 2. Compressed file (.pd_ / .dl_ / .ex_)
                if (compressed_name != task.filename) {
                    fs::path comp = dir / utf8_to_wide(compressed_name);
                    if (file_exists_nonempty(comp.wstring())) {
                        log("  [TRY LOCAL CAB] " + wide_to_utf8(comp.wstring()));
                        if (copy_local_symbol(comp.wstring(), wdest, true, bytes, copy_err, progress_cb)) {
                            res.status = FetchStatus::Downloaded;
                            res.bytes = bytes;
                            res.was_compressed = true;
                            res.source_used = src.location;
                            finish_time();
                            return res;
                        }
                        last_error = copy_err;
                        had_transport_error = true;
                    }
                }

                // 3. file.ptr redirection
                fs::path ptr_file = dir / L"file.ptr";
                if (file_exists_nonempty(ptr_file.wstring())) {
                    std::ifstream pf(ptr_file, std::ios::binary);
                    std::ostringstream ss;
                    ss << pf.rdbuf();
                    std::string target = parse_file_ptr_content(ss.str());
                    if (!target.empty()) {
                        log("  [FILE.PTR] " + wide_to_utf8(ptr_file.wstring()) + " -> " + target);
                        bool target_comp = !target.empty() && target.back() == '_';
                        if (copy_local_symbol(utf8_to_wide(target), wdest, target_comp, bytes, copy_err, progress_cb)) {
                            res.status = FetchStatus::Downloaded;
                            res.bytes = bytes;
                            res.was_compressed = target_comp;
                            res.source_used = target;
                            finish_time();
                            return res;
                        }
                        last_error = copy_err;
                    }
                }
            }
            continue;
        }

        // HTTP / HTTPS Symbol Server
        std::string enc_file = url_encode_segment(task.filename);
        std::string enc_id = url_encode_segment(task.id);
        std::string enc_comp = url_encode_segment(compressed_name);

        struct HttpCandidate {
            std::string url;
            bool compressed;
        };
        std::vector<HttpCandidate> candidates;
        candidates.push_back({src.location + "/" + enc_file + "/" + enc_id + "/" + enc_file, false});
        if (compressed_name != task.filename) {
            candidates.push_back({src.location + "/" + enc_file + "/" + enc_id + "/" + enc_comp, true});
        }

        for (const auto& cand : candidates) {
            std::wstring tmp_path = make_temp_path(wdest);
            log("  [GET] " + cand.url);
            auto cand_start = std::chrono::steady_clock::now();
            HttpOutcome ho = http_download_smart(
                impl_->hSession, cand.url, wdest, tmp_path, config_, progress_cb);

            if (ho.kind == HttpOutcome::Kind::Skipped) {
                DeleteFileW(tmp_path.c_str());
                res.status = FetchStatus::Skipped;
                res.bytes = ho.bytes;
                res.source_used = src.location;
                res.message = ho.error;
                return res;
            }

            if (ho.kind == HttpOutcome::Kind::Success) {
                std::string proc_err;
                if (!decompress_or_move_file(tmp_path, wdest, cand.compressed, proc_err)) {
                    DeleteFileW(tmp_path.c_str());
                    last_error = proc_err;
                    had_transport_error = true;
                    continue;
                }
                DeleteFileW(tmp_path.c_str());
                uint64_t final_bytes = 0;
                file_exists_nonempty(wdest, &final_bytes);
                res.status = FetchStatus::Downloaded;
                res.bytes = final_bytes;
                res.resumed_bytes = std::min(ho.resumed_bytes, final_bytes);
                res.was_compressed = cand.compressed;
                res.source_used = src.location;
                res.elapsed_sec = std::chrono::duration<double>(
                                      std::chrono::steady_clock::now() - cand_start)
                                      .count();
                return res;
            }

            DeleteFileW(tmp_path.c_str());
            if (ho.kind == HttpOutcome::Kind::NotFound) {
                log("    -> 404 Not Found");
                continue;
            }
            log("    -> Error: " + ho.error);
            last_error = ho.error;
            had_transport_error = true;
        }

        // Try HTTP file.ptr fallback
        std::string ptr_url = src.location + "/" + enc_file + "/" + enc_id + "/file.ptr";
        HttpOutcome ptr_ho = http_get_with_retries(
            impl_->hSession, ptr_url, L"", true, config_.insecure_tls, 0, 0, nullptr);
        if (ptr_ho.kind == HttpOutcome::Kind::Success) {
            std::string target = parse_file_ptr_content(ptr_ho.body_text);
            if (!target.empty()) {
                log("  [HTTP FILE.PTR] -> " + target);
                bool target_comp = target.back() == '_';
                std::string err;
                uint64_t bytes = 0;
                if (target.rfind("http://", 0) == 0 || target.rfind("https://", 0) == 0) {
                    std::wstring tmp_path = make_temp_path(wdest);
                    auto redir_start = std::chrono::steady_clock::now();
                    HttpOutcome redir = http_download_smart(
                        impl_->hSession, target, wdest, tmp_path, config_, progress_cb);
                    if (redir.kind == HttpOutcome::Kind::Skipped) {
                        DeleteFileW(tmp_path.c_str());
                        res.status = FetchStatus::Skipped;
                        res.bytes = redir.bytes;
                        res.source_used = target;
                        res.message = redir.error;
                        return res;
                    }
                    if (redir.kind == HttpOutcome::Kind::Success &&
                        decompress_or_move_file(tmp_path, wdest, target_comp, err)) {
                        DeleteFileW(tmp_path.c_str());
                        file_exists_nonempty(wdest, &bytes);
                        res.status = FetchStatus::Downloaded;
                        res.bytes = bytes;
                        res.resumed_bytes = std::min(redir.resumed_bytes, bytes);
                        res.was_compressed = target_comp;
                        res.source_used = target;
                        res.elapsed_sec = std::chrono::duration<double>(
                                              std::chrono::steady_clock::now() - redir_start)
                                              .count();
                        return res;
                    }
                    DeleteFileW(tmp_path.c_str());
                } else if (copy_local_symbol(utf8_to_wide(target), wdest, target_comp, bytes, err, progress_cb)) {
                    res.status = FetchStatus::Downloaded;
                    res.bytes = bytes;
                    res.was_compressed = target_comp;
                    res.source_used = target;
                    finish_time();
                    return res;
                }
            }
        }
    }

    res.status = had_transport_error ? FetchStatus::Failed : FetchStatus::NotFound;
    res.message = last_error.empty() ? "Not found on any configured symbol server" : last_error;
    return res;
}

} // namespace dumpsym

#endif // _WIN32
