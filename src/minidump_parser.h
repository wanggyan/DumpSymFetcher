#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace dumpsym {

enum class CodeViewType {
    None,
    RSDS, // PDB 7.0 (GUID + Age)
    NB10, // PDB 2.0 (Signature + Age)
};

struct ModuleInfo {
    std::string full_path;        // Full path recorded in dump (UTF-8)
    std::string module_name;      // Basename of module (e.g. ntdll.dll)
    uint64_t base_of_image = 0;
    uint32_t size_of_image = 0;
    uint32_t checksum = 0;
    uint32_t time_date_stamp = 0;
    std::string file_version;     // e.g. "10.0.19041.3636"
    bool is_unloaded = false;

    // CodeView / PDB info
    CodeViewType cv_type = CodeViewType::None;
    std::string pdb_full_path;    // Raw PDB path stored in CodeView record
    std::string pdb_name;         // Basename of PDB (e.g. wntdll.pdb)
    std::string pdb_id;           // SymStore PDB identifier (GUID+Age or Sig+Age)
    uint32_t pdb_age = 0;

    bool has_pdb() const {
        return cv_type != CodeViewType::None && !pdb_name.empty() && !pdb_id.empty();
    }

    // SymStore PE binary identifier: <8-hex TimeDateStamp><unpadded-hex SizeOfImage>
    std::string pe_id() const;
};

struct DumpInfo {
    std::string dump_path;
    uint32_t version = 0;
    uint32_t time_date_stamp = 0;
    uint64_t flags = 0;
    std::vector<ModuleInfo> modules;
    std::vector<ModuleInfo> unloaded_modules;
};

struct ParseOptions {
    bool include_unloaded = false;
    bool fallback_pe_memory = true; // Fallback to PE Debug Directory in dump memory if CvRecord is empty
};

// Parse a Windows Minidump (.dmp) file.
// Returns true on success; on failure returns false and populates error_msg.
bool parse_minidump(const std::string& dump_path,
                    DumpInfo& out_info,
                    std::string& error_msg,
                    const ParseOptions& options = {});

// Extract filename component from a Windows or POSIX path.
std::string extract_basename(const std::string& path);

} // namespace dumpsym
