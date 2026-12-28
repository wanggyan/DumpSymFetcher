#pragma once

#include "minidump_parser.h"

#include <string>
#include <vector>

namespace dumpsym {

enum class SymbolSourceKind {
    HttpServer,    // http:// or https:// SymStore server
    LocalOrUnc,    // Local directory or UNC share (\\server\symbols)
};

struct SymbolSource {
    SymbolSourceKind kind = SymbolSourceKind::HttpServer;
    std::string location; // Normalized URL (no trailing slash) or filesystem path
    bool is_cache = false;
};

struct ParsedSymbolPath {
    std::vector<SymbolSource> sources;
    std::string downstream_cache; // First downstream cache found in srv*<cache>*... or cache*<cache>
};

// Parse an _NT_SYMBOL_PATH string (semicolon-separated entries).
// Supports:
//   srv*C:\cache*https://msdl.microsoft.com/download/symbols
//   symsrv*symsrv.dll*C:\cache*https://...
//   cache*C:\cache
//   https://msdl.microsoft.com/download/symbols
//   \\server\symbols
//   D:\local\symbols
ParsedSymbolPath parse_nt_symbol_path(const std::string& nt_sym_path);

// Classify a single server/path string into a SymbolSource.
SymbolSource make_symbol_source(const std::string& raw);

// Build SymStore relative path: "<file>/<id>/<file>" (forward slashes)
std::string make_symstore_relpath(const std::string& filename, const std::string& id);

// Build SymStore compressed filename: replace last character with '_' (e.g. "foo.pdb" -> "foo.pd_")
std::string make_compressed_filename(const std::string& filename);

// Build SymStore 2-tier relative path (for index2.txt stores): "<first2>/<file>/<id>/<file>"
std::string make_symstore_tier2_relpath(const std::string& filename, const std::string& id);

// Case-insensitive wildcard match supporting '*' and '?'.
bool wildcard_match_ci(const std::string& pattern, const std::string& text);

// Heuristic to detect Windows system modules by their recorded dump path.
bool is_windows_system_module(const ModuleInfo& mod);

// Check whether a module passes include/exclude/system filters.
struct ModuleFilter {
    std::vector<std::string> include_patterns;
    std::vector<std::string> exclude_patterns;
    bool skip_system = false;
    bool only_system = false;

    bool matches(const ModuleInfo& mod) const;
};

// Default Microsoft public symbol server URL.
constexpr const char* kDefaultMsSymbolServer = "https://msdl.microsoft.com/download/symbols";

} // namespace dumpsym
