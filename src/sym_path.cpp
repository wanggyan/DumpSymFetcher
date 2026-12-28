#include "sym_path.h"

#include <algorithm>
#include <cctype>

namespace dumpsym {

namespace {

std::string trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

std::string to_lower(const std::string& s) {
    std::string r = s;
    for (char& c : r) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return r;
}

bool starts_with_ci(const std::string& s, const std::string& prefix) {
    if (s.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(s[i])) !=
            std::tolower(static_cast<unsigned char>(prefix[i]))) {
            return false;
        }
    }
    return true;
}

std::vector<std::string> split(const std::string& s, char delim) {
    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= s.size()) {
        size_t pos = s.find(delim, start);
        if (pos == std::string::npos) {
            parts.push_back(s.substr(start));
            break;
        }
        parts.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return parts;
}

std::string strip_trailing_slashes(std::string s) {
    while (s.size() > 1 && (s.back() == '/' || s.back() == '\\')) {
        // Keep root drive like "C:\"
        if (s.size() == 3 && s[1] == ':') {
            break;
        }
        s.pop_back();
    }
    return s;
}

void add_unique_source(std::vector<SymbolSource>& list, const SymbolSource& src) {
    if (src.location.empty()) return;
    std::string key = to_lower(src.location);
    for (const auto& existing : list) {
        if (to_lower(existing.location) == key && existing.kind == src.kind) {
            return;
        }
    }
    list.push_back(src);
}

} // namespace

SymbolSource make_symbol_source(const std::string& raw) {
    std::string s = trim(raw);
    SymbolSource src;
    if (starts_with_ci(s, "http://") || starts_with_ci(s, "https://")) {
        src.kind = SymbolSourceKind::HttpServer;
        src.location = strip_trailing_slashes(s);
    } else {
        src.kind = SymbolSourceKind::LocalOrUnc;
        src.location = strip_trailing_slashes(s);
    }
    return src;
}

ParsedSymbolPath parse_nt_symbol_path(const std::string& nt_sym_path) {
    ParsedSymbolPath result;
    auto entries = split(nt_sym_path, ';');

    for (const auto& raw_entry : entries) {
        std::string entry = trim(raw_entry);
        if (entry.empty()) continue;

        if (starts_with_ci(entry, "cache*")) {
            auto parts = split(entry, '*');
            if (parts.size() >= 2) {
                std::string cache_dir = trim(parts[1]);
                if (!cache_dir.empty()) {
                    if (result.downstream_cache.empty()) {
                        result.downstream_cache = strip_trailing_slashes(cache_dir);
                    }
                    SymbolSource src = make_symbol_source(cache_dir);
                    src.is_cache = true;
                    add_unique_source(result.sources, src);
                }
            }
            continue;
        }

        if (starts_with_ci(entry, "srv*") || starts_with_ci(entry, "symsrv*")) {
            auto parts = split(entry, '*');
            size_t start_idx = starts_with_ci(entry, "symsrv*") ? 2 : 1;
            // In srv*<downstream>*<upstream>...:
            // An empty downstream (srv**https://...) means default cache.
            // Multiple '*' segments can chain local caches and upstream servers.
            for (size_t i = start_idx; i < parts.size(); ++i) {
                std::string seg = trim(parts[i]);
                if (seg.empty()) continue;
                SymbolSource src = make_symbol_source(seg);
                if (i == start_idx && src.kind == SymbolSourceKind::LocalOrUnc &&
                    i + 1 < parts.size()) {
                    // First segment before an upstream is the downstream cache
                    if (result.downstream_cache.empty()) {
                        result.downstream_cache = src.location;
                    }
                    src.is_cache = true;
                }
                add_unique_source(result.sources, src);
            }
            continue;
        }

        // Plain path or URL
        add_unique_source(result.sources, make_symbol_source(entry));
    }

    return result;
}

std::string make_symstore_relpath(const std::string& filename, const std::string& id) {
    return filename + "/" + id + "/" + filename;
}

std::string make_compressed_filename(const std::string& filename) {
    if (filename.empty()) return filename;
    std::string out = filename;
    out.back() = '_';
    return out;
}

std::string make_symstore_tier2_relpath(const std::string& filename, const std::string& id) {
    std::string prefix = filename.substr(0, std::min<size_t>(2, filename.size()));
    return prefix + "/" + filename + "/" + id + "/" + filename;
}

bool wildcard_match_ci(const std::string& pattern, const std::string& text) {
    size_t p = 0, t = 0;
    size_t star_idx = std::string::npos;
    size_t match_idx = 0;

    while (t < text.size()) {
        if (p < pattern.size() &&
            (pattern[p] == '?' ||
             std::tolower(static_cast<unsigned char>(pattern[p])) ==
                 std::tolower(static_cast<unsigned char>(text[t])))) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star_idx = p++;
            match_idx = t;
        } else if (star_idx != std::string::npos) {
            p = star_idx + 1;
            t = ++match_idx;
        } else {
            return false;
        }
    }

    while (p < pattern.size() && pattern[p] == '*') {
        ++p;
    }
    return p == pattern.size();
}

bool is_windows_system_module(const ModuleInfo& mod) {
    std::string lower = to_lower(mod.full_path);
    std::replace(lower.begin(), lower.end(), '/', '\\');

    // Match common Windows OS installation folders
    static const char* kSystemMarkers[] = {
        "\\windows\\system32\\",
        "\\windows\\syswow64\\",
        "\\windows\\winsxs\\",
        "\\windows\\microsoft.net\\",
        "\\windows\\assembly\\",
        "\\windows\\systemapps\\",
        "\\windows\\immersivecontrolpanel\\",
        "\\windows\\globalization\\",
        "\\program files\\windowsapps\\",
        "\\program files\\dotnet\\shared\\",
        "\\program files (x86)\\dotnet\\shared\\",
    };

    for (const char* marker : kSystemMarkers) {
        if (lower.find(marker) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool ModuleFilter::matches(const ModuleInfo& mod) const {
    bool is_sys = is_windows_system_module(mod);
    if (skip_system && is_sys) {
        return false;
    }
    if (only_system && !is_sys) {
        return false;
    }

    if (!include_patterns.empty()) {
        bool matched = false;
        for (const auto& pat : include_patterns) {
            if (wildcard_match_ci(pat, mod.module_name) ||
                (!mod.pdb_name.empty() && wildcard_match_ci(pat, mod.pdb_name)) ||
                wildcard_match_ci(pat, mod.full_path)) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            return false;
        }
    }

    for (const auto& pat : exclude_patterns) {
        if (wildcard_match_ci(pat, mod.module_name) ||
            (!mod.pdb_name.empty() && wildcard_match_ci(pat, mod.pdb_name)) ||
            wildcard_match_ci(pat, mod.full_path)) {
            return false;
        }
    }

    return true;
}

} // namespace dumpsym
