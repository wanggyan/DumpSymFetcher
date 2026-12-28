#include "downloader.h"
#include "minidump_parser.h"
#include "progress_ui.h"
#include "sym_path.h"
#include "thread_pool.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#endif

namespace {

struct CliOptions {
    std::vector<std::string> dump_files;
    std::vector<std::string> servers;
    std::string output_dir;
    bool output_explicit = false;
    bool no_env = false;
    bool fetch_pdb = true;
    bool fetch_pe = false;
    bool include_unloaded = false;
    bool flat_layout = false;
    bool force = false;
    bool list_only = false;
    bool insecure_tls = false;
    bool verbose = false;
    int jobs = 8;
    int timeout_sec = 30;
    int retries = 2;
    int chunks = 1;
    uint64_t chunk_threshold = 4ULL * 1024ULL * 1024ULL;
    uint64_t max_file_size = 0;
    bool resume = false;
    std::string proxy;
    std::string report_path;
    dumpsym::ModuleFilter filter;
};

#ifdef _WIN32
std::string wide_to_utf8(const wchar_t* w) {
    if (!w || !*w) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 1) return {};
    std::string s(static_cast<size_t>(len - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], len, nullptr, nullptr);
    return s;
}

std::string get_env_utf8(const wchar_t* name) {
    DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) return {};
    std::wstring buf(needed, L'\0');
    DWORD written = GetEnvironmentVariableW(name, &buf[0], needed);
    if (written == 0) return {};
    buf.resize(written);
    return wide_to_utf8(buf.c_str());
}

std::vector<std::string> get_utf8_args(int argc, char* argv[]) {
    int wargc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv && wargc > 0) {
        std::vector<std::string> args;
        args.reserve(static_cast<size_t>(wargc));
        for (int i = 0; i < wargc; ++i) {
            args.push_back(wide_to_utf8(wargv[i]));
        }
        LocalFree(wargv);
        return args;
    }
    std::vector<std::string> fallback;
    for (int i = 0; i < argc; ++i) fallback.emplace_back(argv[i]);
    return fallback;
}
#else
std::string get_env_utf8(const char* name) {
    const char* v = std::getenv(name);
    return v ? std::string(v) : std::string();
}
#endif

std::string get_default_output_dir() {
#ifdef _WIN32
    std::string progdata = get_env_utf8(L"PROGRAMDATA");
    if (!progdata.empty()) {
        while (!progdata.empty() && (progdata.back() == '\\' || progdata.back() == '/')) {
            progdata.pop_back();
        }
        return progdata + "\\Dbg\\sym";
    }
    return "C:\\ProgramData\\Dbg\\sym";
#else
    return "symbols";
#endif
}

std::string to_lower_copy(const std::string& s) {
    std::string r = s;
    for (char& c : r) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return r;
}

bool parse_byte_size(const std::string& raw, uint64_t& out_bytes) {
    if (raw.empty()) return false;
    std::string s = to_lower_copy(raw);
    size_t idx = 0;
    while (idx < s.size() && (std::isdigit(static_cast<unsigned char>(s[idx])) || s[idx] == '.')) {
        ++idx;
    }
    if (idx == 0) return false;
    double val = 0.0;
    try {
        val = std::stod(s.substr(0, idx));
    } catch (...) {
        return false;
    }
    if (val < 0.0) return false;

    std::string unit = s.substr(idx);
    uint64_t mult = 1;
    if (unit.empty() || unit == "b") {
        mult = 1;
    } else if (unit == "k" || unit == "kb") {
        mult = 1024ULL;
    } else if (unit == "m" || unit == "mb") {
        mult = 1024ULL * 1024ULL;
    } else if (unit == "g" || unit == "gb") {
        mult = 1024ULL * 1024ULL * 1024ULL;
    } else {
        return false;
    }
    out_bytes = static_cast<uint64_t>(val * static_cast<double>(mult));
    return true;
}

std::string format_bytes(uint64_t bytes) {
    char buf[64];
    if (bytes >= 1024ULL * 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.2f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
    } else if (bytes >= 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.1f KB", static_cast<double>(bytes) / 1024.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
    }
    return buf;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04X", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string csv_escape(const std::string& s) {
    if (s.find_first_of(",\"\r\n") == std::string::npos) {
        return s;
    }
    std::string out = "\"";
    for (char c : s) {
        if (c == '"') out += "\"\"";
        else out.push_back(c);
    }
    out += "\"";
    return out;
}

const char* status_to_string(dumpsym::FetchStatus st) {
    switch (st) {
        case dumpsym::FetchStatus::Downloaded: return "DOWNLOADED";
        case dumpsym::FetchStatus::Cached: return "CACHED";
        case dumpsym::FetchStatus::Skipped: return "SKIPPED";
        case dumpsym::FetchStatus::NotFound: return "NOT_FOUND";
        case dumpsym::FetchStatus::Failed: return "FAILED";
    }
    return "UNKNOWN";
}

void print_usage(const std::string& exe_name) {
    std::cout
        << "DumpSymFetcher v1.0.0 - Windows Minidump Automatic Symbol Fetcher\n\n"
        << "Usage:\n"
        << "  " << exe_name << " [options] <dump1.dmp> [dump2.dmp ...]\n\n"
        << "Options:\n"
        << "  -o, --output <dir>       Output local symbol cache directory (default:\n"
        << "                           downstream cache from _NT_SYMBOL_PATH, or\n"
        << "                           %PROGRAMDATA%\\Dbg\\sym matching WinDbg default)\n"
        << "  -s, --server <url|path>  Symbol server URL or local/UNC path (repeatable).\n"
        << "                           Supports HTTP/HTTPS SymStore, \\\\server\\symbols, or srv* syntax.\n"
        << "  --no-env                 Ignore _NT_SYMBOL_PATH environment variable\n"
        << "  --pe                     Also fetch PE binaries (.dll/.exe/.sys) in addition to PDBs\n"
        << "  --pe-only                Only fetch PE binaries (skip PDBs)\n"
        << "  --include-unloaded       Also include unloaded modules from dump (for PE fetching)\n"
        << "  --include <glob>         Only fetch modules matching wildcard (repeatable, e.g. \"App*\")\n"
        << "  --exclude <glob>         Exclude modules matching wildcard (repeatable)\n"
        << "  --skip-system            Skip Windows system modules (System32/SysWOW64/WinSxS/...)\n"
        << "  --only-system            Only fetch Windows system modules\n"
        << "  -j, --jobs <N>           Concurrent download threads (default: 8)\n"
        << "  --chunks <N>             Parallel HTTP Range connections per large file (default: 1, off;\n"
        << "                           try --chunks 4 when proxy is unavailable; auto-fallback if unsupported)\n"
        << "  --chunk-threshold <size> Minimum file size to enable --chunks (default: 4M)\n"
        << "  --resume                 Keep partial files and resume interrupted downloads (default: off)\n"
        << "  --max-size <size>        Skip remote files larger than <size>, e.g. 20M (default: unlimited)\n"
        << "  --timeout <sec>          HTTP request timeout in seconds (default: 30)\n"
        << "  --retries <N>            Retry count on transient errors (default: 2)\n"
        << "  --proxy <url>            HTTP proxy (e.g. http://127.0.0.1:7890)\n"
        << "  --insecure               Ignore HTTPS TLS certificate errors (internal servers)\n"
        << "  --flat                   Save files directly under output dir instead of SymStore tree\n"
        << "  --force                  Re-download even if file already exists in output dir\n"
        << "  --list, --dry-run        Parse dump and list required symbols without downloading\n"
        << "  --report <file>          Export result summary to .json or .csv file\n"
        << "  -v, --verbose            Print detailed URL / status logs\n"
        << "  -h, --help               Show this help message\n\n"
        << "Examples:\n"
        << "  " << exe_name << " crash.dmp -o C:\\Symbols\n"
        << "  " << exe_name << " crash.dmp -s http://sym.example.com/symbols -s https://msdl.microsoft.com/download/symbols --pe -o C:\\Symbols\n"
        << "  " << exe_name << " crash.dmp --skip-system -s \\\\my-server\\symbols -o D:\\SymCache\n"
        << "  " << exe_name << " crash.dmp --list\n";
}

bool parse_cli(const std::vector<std::string>& args, CliOptions& opts) {
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto need_val = [&](const char* opt_name) -> std::string {
            if (i + 1 >= args.size()) {
                std::cerr << "Error: Missing value for " << opt_name << "\n";
                std::exit(2);
            }
            return args[++i];
        };

        if (a == "-h" || a == "--help") {
            print_usage(dumpsym::extract_basename(args[0]));
            std::exit(0);
        } else if (a == "-o" || a == "--output") {
            opts.output_dir = need_val("-o/--output");
            opts.output_explicit = true;
        } else if (a == "-s" || a == "--server") {
            opts.servers.push_back(need_val("-s/--server"));
        } else if (a == "--no-env") {
            opts.no_env = true;
        } else if (a == "--pe") {
            opts.fetch_pe = true;
        } else if (a == "--pe-only") {
            opts.fetch_pdb = false;
            opts.fetch_pe = true;
        } else if (a == "--include-unloaded") {
            opts.include_unloaded = true;
        } else if (a == "--include") {
            opts.filter.include_patterns.push_back(need_val("--include"));
        } else if (a == "--exclude") {
            opts.filter.exclude_patterns.push_back(need_val("--exclude"));
        } else if (a == "--skip-system") {
            opts.filter.skip_system = true;
        } else if (a == "--only-system") {
            opts.filter.only_system = true;
        } else if (a == "-j" || a == "--jobs") {
            opts.jobs = std::max(1, std::atoi(need_val("-j/--jobs").c_str()));
        } else if (a == "--chunks") {
            opts.chunks = std::max(1, std::min(16, std::atoi(need_val("--chunks").c_str())));
        } else if (a == "--chunk-threshold") {
            std::string v = need_val("--chunk-threshold");
            if (!parse_byte_size(v, opts.chunk_threshold) || opts.chunk_threshold == 0) {
                std::cerr << "Error: Invalid --chunk-threshold value: " << v << "\n";
                return false;
            }
        } else if (a == "--resume") {
            opts.resume = true;
        } else if (a == "--max-size") {
            std::string v = need_val("--max-size");
            if (!parse_byte_size(v, opts.max_file_size)) {
                std::cerr << "Error: Invalid --max-size value: " << v << "\n";
                return false;
            }
        } else if (a == "--timeout") {
            opts.timeout_sec = std::max(1, std::atoi(need_val("--timeout").c_str()));
        } else if (a == "--retries") {
            opts.retries = std::max(0, std::atoi(need_val("--retries").c_str()));
        } else if (a == "--proxy") {
            opts.proxy = need_val("--proxy");
        } else if (a == "--insecure") {
            opts.insecure_tls = true;
        } else if (a == "--flat") {
            opts.flat_layout = true;
        } else if (a == "--force") {
            opts.force = true;
        } else if (a == "--list" || a == "--dry-run") {
            opts.list_only = true;
        } else if (a == "--report") {
            opts.report_path = need_val("--report");
        } else if (a == "-v" || a == "--verbose") {
            opts.verbose = true;
        } else if (!a.empty() && a[0] == '-') {
            std::cerr << "Error: Unknown option: " << a << "\n";
            return false;
        } else {
            opts.dump_files.push_back(a);
        }
    }

    if (opts.dump_files.empty()) {
        std::cerr << "Error: No dump file specified. Use --help for usage.\n";
        return false;
    }
    return true;
}

bool write_report(const std::string& path, const std::vector<dumpsym::FetchResult>& results) {
#ifdef _WIN32
    int wlen = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
    std::wstring wpath(wlen > 0 ? static_cast<size_t>(wlen - 1) : 0, L'\0');
    if (wlen > 0) {
        MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, &wpath[0], wlen);
    }
    std::ofstream ofs(std::filesystem::path(wpath), std::ios::binary | std::ios::trunc);
#else
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
#endif
    if (!ofs.is_open()) {
        std::cerr << "Error: Failed to write report file: " << path << "\n";
        return false;
    }

    std::string lower = to_lower_copy(path);
    if (lower.size() >= 5 && lower.substr(lower.size() - 5) == ".json") {
        ofs << "[\n";
        for (size_t i = 0; i < results.size(); ++i) {
            const auto& r = results[i];
            ofs << "  {\n"
                << "    \"kind\": \"" << (r.task.kind == dumpsym::ArtifactKind::Pdb ? "PDB" : "PE") << "\",\n"
                << "    \"module\": \"" << json_escape(r.task.module_name) << "\",\n"
                << "    \"filename\": \"" << json_escape(r.task.filename) << "\",\n"
                << "    \"id\": \"" << json_escape(r.task.id) << "\",\n"
                << "    \"status\": \"" << status_to_string(r.status) << "\",\n"
                << "    \"bytes\": " << r.bytes << ",\n"
                << "    \"compressed\": " << (r.was_compressed ? "true" : "false") << ",\n"
                << "    \"source\": \"" << json_escape(r.source_used) << "\",\n"
                << "    \"local_path\": \"" << json_escape(r.local_path) << "\",\n"
                << "    \"message\": \"" << json_escape(r.message) << "\"\n"
                << "  }" << (i + 1 < results.size() ? "," : "") << "\n";
        }
        ofs << "]\n";
    } else {
        ofs << "kind,module,filename,id,status,bytes,compressed,source,local_path,message\n";
        for (const auto& r : results) {
            ofs << (r.task.kind == dumpsym::ArtifactKind::Pdb ? "PDB" : "PE") << ","
                << csv_escape(r.task.module_name) << ","
                << csv_escape(r.task.filename) << ","
                << csv_escape(r.task.id) << ","
                << status_to_string(r.status) << ","
                << r.bytes << ","
                << (r.was_compressed ? "true" : "false") << ","
                << csv_escape(r.source_used) << ","
                << csv_escape(r.local_path) << ","
                << csv_escape(r.message) << "\n";
        }
    }
    return true;
}

} // namespace

int main(int argc, char* argv[]) {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    std::vector<std::string> args = get_utf8_args(argc, argv);
#else
    std::vector<std::string> args(argv, argv + argc);
#endif

    CliOptions opts;
    opts.output_dir = get_default_output_dir();
    if (!parse_cli(args, opts)) {
        return 2;
    }

    // Build symbol source list from --server and _NT_SYMBOL_PATH
    std::vector<dumpsym::SymbolSource> sources;
    std::set<std::string> seen_sources;
    auto append_parsed_sources = [&](const std::string& raw) {
        auto parsed = dumpsym::parse_nt_symbol_path(raw);
        if (!opts.output_explicit && !parsed.downstream_cache.empty()) {
            opts.output_dir = parsed.downstream_cache;
            opts.output_explicit = true;
        }
        for (const auto& s : parsed.sources) {
            std::string key = std::to_string(static_cast<int>(s.kind)) + "|" + to_lower_copy(s.location);
            if (seen_sources.insert(key).second) {
                sources.push_back(s);
            }
        }
    };

    for (const auto& s : opts.servers) {
        append_parsed_sources(s);
    }

    if (!opts.no_env) {
#ifdef _WIN32
        std::string env_sym = get_env_utf8(L"_NT_SYMBOL_PATH");
#else
        std::string env_sym = get_env_utf8("_NT_SYMBOL_PATH");
#endif
        if (!env_sym.empty()) {
            append_parsed_sources(env_sym);
        }
    }

    if (sources.empty()) {
        sources.push_back(dumpsym::make_symbol_source(dumpsym::kDefaultMsSymbolServer));
    }

    // Parse all dump files and collect unique symbol fetch tasks
    dumpsym::ParseOptions parse_opts;
    parse_opts.include_unloaded = opts.include_unloaded;
    parse_opts.fallback_pe_memory = true;

    std::vector<dumpsym::FetchTask> tasks;
    std::set<std::string> dedup_keys;
    size_t total_modules = 0;
    size_t matched_modules = 0;
    size_t skipped_no_pdb = 0;

    for (const auto& dump_path : opts.dump_files) {
        dumpsym::DumpInfo info;
        std::string err;
        std::cout << "[Parse] " << dump_path << "\n";
        if (!dumpsym::parse_minidump(dump_path, info, err, parse_opts)) {
            std::cerr << "  Error: " << err << "\n";
            return 1;
        }
        std::cout << "  Modules: " << info.modules.size();
        if (opts.include_unloaded) {
            std::cout << " (unloaded: " << info.unloaded_modules.size() << ")";
        }
        std::cout << "\n";

        auto process_module = [&](const dumpsym::ModuleInfo& mod) {
            ++total_modules;
            if (!opts.filter.matches(mod)) {
                return;
            }
            ++matched_modules;

            if (opts.fetch_pdb) {
                if (mod.has_pdb()) {
                    std::string key = "PDB|" + to_lower_copy(mod.pdb_name) + "|" + to_lower_copy(mod.pdb_id);
                    if (dedup_keys.insert(key).second) {
                        tasks.push_back({dumpsym::ArtifactKind::Pdb, mod.module_name, mod.pdb_name, mod.pdb_id});
                    }
                } else if (!mod.is_unloaded) {
                    ++skipped_no_pdb;
                }
            }

            if (opts.fetch_pe && !mod.module_name.empty() && mod.size_of_image > 0) {
                std::string pe_id = mod.pe_id();
                std::string key = "PE|" + to_lower_copy(mod.module_name) + "|" + to_lower_copy(pe_id);
                if (dedup_keys.insert(key).second) {
                    tasks.push_back({dumpsym::ArtifactKind::PeBinary, mod.module_name, mod.module_name, pe_id});
                }
            }
        };

        for (const auto& m : info.modules) process_module(m);
        if (opts.include_unloaded) {
            for (const auto& m : info.unloaded_modules) process_module(m);
        }
    }

    std::cout << "[Plan] Matched modules: " << matched_modules << "/" << total_modules
              << ", unique artifacts to fetch: " << tasks.size();
    if (skipped_no_pdb > 0) {
        std::cout << " (modules without CodeView PDB: " << skipped_no_pdb << ")";
    }
    std::cout << "\n";

    if (opts.list_only) {
        std::cout << "\nRequired artifacts:\n";
        for (size_t i = 0; i < tasks.size(); ++i) {
            const auto& t = tasks[i];
            std::cout << "  " << std::setw(4) << (i + 1) << ". ["
                      << (t.kind == dumpsym::ArtifactKind::Pdb ? "PDB" : "PE ") << "] "
                      << dumpsym::make_symstore_relpath(t.filename, t.id)
                      << "  (module: " << t.module_name << ")\n";
        }
        return 0;
    }

    if (tasks.empty()) {
        std::cout << "Nothing to download.\n";
        return 0;
    }

    std::cout << "[Config] Output: " << opts.output_dir
              << " | Threads: " << opts.jobs
              << " | Layout: " << (opts.flat_layout ? "flat" : "SymStore");
    if (opts.chunks > 1) {
        std::cout << " | Chunks: " << opts.chunks
                  << " (>=" << format_bytes(opts.chunk_threshold) << ")";
    }
    if (opts.resume) {
        std::cout << " | Resume: ON";
    }
    if (opts.max_file_size > 0) {
        std::cout << " | MaxSize: " << format_bytes(opts.max_file_size);
    }
    std::cout << "\n";
    std::cout << "[Servers]\n";
    for (size_t i = 0; i < sources.size(); ++i) {
        std::cout << "  " << (i + 1) << ". ["
                  << (sources[i].kind == dumpsym::SymbolSourceKind::HttpServer ? "HTTP" : "PATH")
                  << "] " << sources[i].location << "\n";
    }

    dumpsym::ProgressUI progress_ui(tasks.size());
    dumpsym::DownloaderConfig dl_cfg;
    dl_cfg.sources = sources;
    dl_cfg.output_dir = opts.output_dir;
    dl_cfg.flat_layout = opts.flat_layout;
    dl_cfg.force = opts.force;
    dl_cfg.insecure_tls = opts.insecure_tls;
    dl_cfg.verbose = opts.verbose;
    dl_cfg.timeout_sec = opts.timeout_sec;
    dl_cfg.retries = opts.retries;
    dl_cfg.chunks = opts.chunks;
    dl_cfg.chunk_threshold = opts.chunk_threshold;
    dl_cfg.max_file_size = opts.max_file_size;
    dl_cfg.resume = opts.resume;
    dl_cfg.proxy = opts.proxy;
    dl_cfg.log_fn = [&progress_ui](const std::string& msg) {
        progress_ui.log_line(msg);
    };

    dumpsym::SymbolDownloader downloader(std::move(dl_cfg));
    std::string init_err;
    if (!downloader.init(init_err)) {
        std::cerr << "Error: " << init_err << "\n";
        return 1;
    }

    auto t_start = std::chrono::steady_clock::now();
    dumpsym::ThreadPool pool(static_cast<size_t>(opts.jobs));
    std::vector<std::future<dumpsym::FetchResult>> futures;
    futures.reserve(tasks.size());

    std::atomic<uint64_t> next_transfer_id{1};

    for (const auto& task : tasks) {
        futures.push_back(pool.enqueue([&, task]() {
            uint64_t tid = next_transfer_id.fetch_add(1, std::memory_order_relaxed);
            auto progress_cb = [&progress_ui, tid, &task](const dumpsym::DownloadProgress& p) {
                progress_ui.update_transfer(tid, task.filename, p.downloaded_bytes, p.total_bytes, p.active_chunks, p.reset);
            };

            dumpsym::FetchResult r = downloader.fetch(task, progress_cb);

            std::ostringstream oss;
            oss << "[" << std::setw(10) << std::left << status_to_string(r.status) << std::right << "] "
                << "[" << (task.kind == dumpsym::ArtifactKind::Pdb ? "PDB" : "PE ") << "] "
                << task.filename << " (" << task.id << ")";
            if (r.status == dumpsym::FetchStatus::Downloaded) {
                uint64_t net_bytes = (r.bytes >= r.resumed_bytes) ? (r.bytes - r.resumed_bytes) : r.bytes;
                oss << " - " << format_bytes(r.bytes);
                if (r.resumed_bytes > 0) {
                    oss << " (resumed " << format_bytes(r.resumed_bytes) << ")";
                }
                if (r.elapsed_sec > 0.001) {
                    oss << " in " << dumpsym::ProgressUI::format_duration(r.elapsed_sec)
                        << " (" << dumpsym::ProgressUI::format_speed(
                                       static_cast<double>(net_bytes) / r.elapsed_sec)
                        << ")";
                }
                if (r.was_compressed) oss << " [extracted]";
            } else if (r.status == dumpsym::FetchStatus::Cached) {
                oss << " - " << format_bytes(r.bytes);
            } else if (r.status == dumpsym::FetchStatus::Skipped) {
                oss << " - " << format_bytes(r.bytes) << " (" << r.message << ")";
            } else if (!r.message.empty()) {
                oss << " - " << r.message;
            }

            uint64_t added_bytes = 0;
            if (r.status == dumpsym::FetchStatus::Downloaded) {
                added_bytes = (r.bytes >= r.resumed_bytes) ? (r.bytes - r.resumed_bytes) : r.bytes;
            }
            progress_ui.complete_task(tid, oss.str(), added_bytes);
            return r;
        }));
    }

    std::vector<dumpsym::FetchResult> results;
    results.reserve(tasks.size());
    size_t n_downloaded = 0, n_cached = 0, n_skipped = 0, n_not_found = 0, n_failed = 0;
    uint64_t total_downloaded_bytes = 0;
    uint64_t total_resumed_bytes = 0;

    for (auto& fut : futures) {
        dumpsym::FetchResult r = fut.get();
        switch (r.status) {
            case dumpsym::FetchStatus::Downloaded:
                ++n_downloaded;
                total_downloaded_bytes += (r.bytes >= r.resumed_bytes) ? (r.bytes - r.resumed_bytes) : r.bytes;
                total_resumed_bytes += r.resumed_bytes;
                break;
            case dumpsym::FetchStatus::Cached:
                ++n_cached;
                break;
            case dumpsym::FetchStatus::Skipped:
                ++n_skipped;
                break;
            case dumpsym::FetchStatus::NotFound:
                ++n_not_found;
                break;
            case dumpsym::FetchStatus::Failed:
                ++n_failed;
                break;
        }
        results.push_back(std::move(r));
    }

    progress_ui.finish();

    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t_start)
                          .count();

    double total_elapsed_sec = static_cast<double>(elapsed_ms) / 1000.0;
    std::cout << "\n==================== Summary ====================\n"
              << "  Downloaded : " << n_downloaded << " (" << format_bytes(total_downloaded_bytes) << ")";
    if (total_resumed_bytes > 0) {
        std::cout << " + resumed " << format_bytes(total_resumed_bytes);
    }
    if (elapsed_ms > 0 && total_downloaded_bytes > 0) {
        double avg_bps = static_cast<double>(total_downloaded_bytes) / total_elapsed_sec;
        std::cout << " | Avg Speed: " << dumpsym::ProgressUI::format_speed(avg_bps);
    }
    std::cout << "\n"
              << "  Cached     : " << n_cached << "\n";
    if (n_skipped > 0) {
        std::cout << "  Skipped    : " << n_skipped << " (exceeded --max-size)\n";
    }
    std::cout << "  Not Found  : " << n_not_found << "\n"
              << "  Failed     : " << n_failed << "\n"
              << "  Elapsed    : " << dumpsym::ProgressUI::format_duration(total_elapsed_sec)
              << " (" << std::fixed << std::setprecision(2) << total_elapsed_sec << " s)\n"
              << "  Cache Dir  : " << opts.output_dir << "\n";
    if (!opts.flat_layout) {
        std::cout << "  WinDbg Path: srv*" << opts.output_dir << "\n";
    }
    std::cout << "=================================================\n";

    if (!opts.report_path.empty()) {
        if (write_report(opts.report_path, results)) {
            std::cout << "[Report] Saved to " << opts.report_path << "\n";
        }
    }

    return (n_failed > 0) ? 1 : 0;
}
