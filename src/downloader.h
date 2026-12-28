#pragma once

#include "sym_path.h"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace dumpsym {

enum class ArtifactKind {
    Pdb,
    PeBinary,
};

struct FetchTask {
    ArtifactKind kind = ArtifactKind::Pdb;
    std::string module_name; // Source module name (e.g. ntdll.dll)
    std::string filename;    // Target file name (e.g. wntdll.pdb or ntdll.dll)
    std::string id;          // SymStore key (GUID+Age or TimeDateStamp+SizeOfImage)
};

enum class FetchStatus {
    Downloaded,
    Cached,
    Skipped,
    NotFound,
    Failed,
};

struct FetchResult {
    FetchTask task;
    FetchStatus status = FetchStatus::NotFound;
    std::string local_path;
    std::string source_used;
    std::string message;
    uint64_t bytes = 0;
    uint64_t resumed_bytes = 0; // Bytes already present on disk before resuming
    double elapsed_sec = 0.0;
    bool was_compressed = false;
};

struct DownloadProgress {
    uint64_t downloaded_bytes = 0;
    uint64_t total_bytes = 0; // 0 when Content-Length is unknown
    int active_chunks = 1;    // >1 when Range multi-connection chunking is active
    bool reset = false;       // Explicit reset (e.g. server ignored Range and restarted from 0)
};

using ProgressCallback = std::function<void(const DownloadProgress&)>;

struct DownloaderConfig {
    std::vector<SymbolSource> sources;
    std::string output_dir;
    bool flat_layout = false;
    bool force = false;
    bool insecure_tls = false;
    bool verbose = false;
    int timeout_sec = 30;
    int retries = 2;
    int chunks = 1;                                      // 1 = single connection (default); >1 = Range multi-connection
    uint64_t chunk_threshold = 4ULL * 1024ULL * 1024ULL; // Minimum size (bytes) to split into chunks
    uint64_t max_file_size = 0;                          // 0 = unlimited; skip remote files larger than this
    bool resume = false;                                 // Keep partial files and resume interrupted downloads
    std::string proxy;                                   // Optional: e.g. "http://127.0.0.1:7890"
    std::function<void(const std::string&)> log_fn;
};

class SymbolDownloader {
public:
    explicit SymbolDownloader(DownloaderConfig config);
    ~SymbolDownloader();

    SymbolDownloader(const SymbolDownloader&) = delete;
    SymbolDownloader& operator=(const SymbolDownloader&) = delete;

    // Initialize underlying HTTP session and output directory.
    bool init(std::string& error_msg);

    // Fetch a single symbol/PE artifact. Thread-safe after init().
    FetchResult fetch(const FetchTask& task, ProgressCallback progress_cb = nullptr) const;

    // Compute the destination path for a task in output_dir.
    std::string resolve_dest_path(const FetchTask& task) const;

private:
    struct Impl;
    DownloaderConfig config_;
    Impl* impl_ = nullptr;
};

} // namespace dumpsym
