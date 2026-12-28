#include "minidump_parser.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#endif

namespace dumpsym {

namespace {

constexpr uint32_t kMinidumpSignature = 0x504D444D; // "MDMP"
constexpr uint32_t kStreamModuleList = 4;
constexpr uint32_t kStreamMemoryList = 5;
constexpr uint32_t kStreamMemory64List = 9;
constexpr uint32_t kStreamUnloadedModuleList = 14;

constexpr uint32_t kCvSignatureRSDS = 0x53445352; // "RSDS"
constexpr uint32_t kCvSignatureNB10 = 0x3031424E; // "NB10"

constexpr uint32_t kImageDebugTypeCodeView = 2;

inline uint16_t read_u16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) |
           (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t read_u32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t read_u64(const uint8_t* p) {
    return static_cast<uint64_t>(read_u32(p)) |
           (static_cast<uint64_t>(read_u32(p + 4)) << 32);
}

std::string utf16le_to_utf8(const uint8_t* data, size_t byte_len) {
    std::string out;
    size_t count = byte_len / 2;
    out.reserve(count);

    for (size_t i = 0; i < count; ++i) {
        uint32_t cp = read_u16(data + i * 2);
        if (cp == 0) {
            break;
        }
        // Handle UTF-16 surrogate pairs
        if (cp >= 0xD800 && cp <= 0xDBFF && (i + 1) < count) {
            uint32_t low = read_u16(data + (i + 1) * 2);
            if (low >= 0xDC00 && low <= 0xDFFF) {
                cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                ++i;
            }
        }
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}

class BinaryReader {
public:
    bool open(const std::string& path, std::string& error_msg) {
#ifdef _WIN32
        int wlen = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
        if (wlen > 0) {
            std::wstring wpath(static_cast<size_t>(wlen - 1), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, &wpath[0], wlen);
            stream_.open(std::filesystem::path(wpath), std::ios::binary | std::ios::ate);
        } else {
            stream_.open(path, std::ios::binary | std::ios::ate);
        }
#else
        stream_.open(path, std::ios::binary | std::ios::ate);
#endif
        if (!stream_.is_open()) {
            error_msg = "Failed to open dump file: " + path;
            return false;
        }
        auto end_pos = stream_.tellg();
        if (end_pos < 0) {
            error_msg = "Failed to determine file size: " + path;
            return false;
        }
        file_size_ = static_cast<uint64_t>(end_pos);
        stream_.seekg(0, std::ios::beg);
        return true;
    }

    uint64_t size() const { return file_size_; }

    bool read_at(uint64_t offset, void* dst, size_t len) {
        if (len == 0) {
            return true;
        }
        if (offset > file_size_ || len > file_size_ - offset) {
            return false;
        }
        stream_.clear();
        stream_.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
        if (!stream_.good()) {
            return false;
        }
        stream_.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(len));
        return stream_.gcount() == static_cast<std::streamsize>(len);
    }

    bool read_bytes(uint64_t offset, size_t len, std::vector<uint8_t>& out) {
        out.resize(len);
        return read_at(offset, out.data(), len);
    }

    bool read_minidump_string(uint64_t rva, std::string& out) {
        uint8_t len_buf[4];
        if (!read_at(rva, len_buf, 4)) {
            return false;
        }
        uint32_t byte_len = read_u32(len_buf);
        if (byte_len == 0) {
            out.clear();
            return true;
        }
        // Guard against corrupted huge string lengths (> 1 MB)
        if (byte_len > 1024 * 1024) {
            return false;
        }
        std::vector<uint8_t> raw;
        if (!read_bytes(rva + 4, byte_len, raw)) {
            return false;
        }
        out = utf16le_to_utf8(raw.data(), raw.size());
        return true;
    }

private:
    std::ifstream stream_;
    uint64_t file_size_ = 0;
};

struct MemoryRange {
    uint64_t start_va = 0;
    uint64_t size = 0;
    uint64_t file_offset = 0;
};

class DumpMemoryIndex {
public:
    void add_range(uint64_t va, uint64_t size, uint64_t file_offset) {
        if (size == 0) return;
        ranges_.push_back({va, size, file_offset});
    }

    void finalize() {
        std::sort(ranges_.begin(), ranges_.end(),
                  [](const MemoryRange& a, const MemoryRange& b) {
                      return a.start_va < b.start_va;
                  });
    }

    bool empty() const { return ranges_.empty(); }

    bool read_va(BinaryReader& reader, uint64_t va, void* dst, size_t len) const {
        if (len == 0) return true;
        if (ranges_.empty()) return false;

        uint8_t* out = static_cast<uint8_t*>(dst);
        uint64_t cur_va = va;
        size_t remaining = len;

        while (remaining > 0) {
            // Find last range with start_va <= cur_va
            auto it = std::upper_bound(
                ranges_.begin(), ranges_.end(), cur_va,
                [](uint64_t addr, const MemoryRange& r) { return addr < r.start_va; });
            if (it == ranges_.begin()) {
                return false;
            }
            --it;
            if (cur_va >= it->start_va + it->size) {
                return false;
            }
            uint64_t offset_in_range = cur_va - it->start_va;
            uint64_t avail = it->size - offset_in_range;
            size_t chunk = static_cast<size_t>(std::min<uint64_t>(remaining, avail));
            if (!reader.read_at(it->file_offset + offset_in_range, out, chunk)) {
                return false;
            }
            out += chunk;
            cur_va += chunk;
            remaining -= chunk;
        }
        return true;
    }

private:
    std::vector<MemoryRange> ranges_;
};

bool parse_codeview_record(const uint8_t* data, size_t size, ModuleInfo& mod) {
    if (size < 4) {
        return false;
    }
    uint32_t sig = read_u32(data);
    if (sig == kCvSignatureRSDS && size >= 24) {
        uint32_t d1 = read_u32(data + 4);
        uint16_t d2 = read_u16(data + 8);
        uint16_t d3 = read_u16(data + 10);
        const uint8_t* d4 = data + 12;
        uint32_t age = read_u32(data + 20);

        // Extract null-terminated PDB path
        const char* path_start = reinterpret_cast<const char*>(data + 24);
        size_t max_path = size - 24;
        size_t path_len = 0;
        while (path_len < max_path && path_start[path_len] != '\0') {
            ++path_len;
        }

        char id_buf[64];
        std::snprintf(id_buf, sizeof(id_buf),
                      "%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%X",
                      d1, d2, d3,
                      d4[0], d4[1], d4[2], d4[3],
                      d4[4], d4[5], d4[6], d4[7],
                      age);

        mod.cv_type = CodeViewType::RSDS;
        mod.pdb_age = age;
        mod.pdb_id = id_buf;
        mod.pdb_full_path.assign(path_start, path_len);
        mod.pdb_name = extract_basename(mod.pdb_full_path);
        return !mod.pdb_name.empty();
    }

    if (sig == kCvSignatureNB10 && size >= 16) {
        // offset at data+4 (4 bytes)
        uint32_t signature = read_u32(data + 8);
        uint32_t age = read_u32(data + 12);

        const char* path_start = reinterpret_cast<const char*>(data + 16);
        size_t max_path = size - 16;
        size_t path_len = 0;
        while (path_len < max_path && path_start[path_len] != '\0') {
            ++path_len;
        }

        char id_buf[32];
        std::snprintf(id_buf, sizeof(id_buf), "%08X%X", signature, age);

        mod.cv_type = CodeViewType::NB10;
        mod.pdb_age = age;
        mod.pdb_id = id_buf;
        mod.pdb_full_path.assign(path_start, path_len);
        mod.pdb_name = extract_basename(mod.pdb_full_path);
        return !mod.pdb_name.empty();
    }

    return false;
}

bool try_extract_cv_from_pe_memory(BinaryReader& reader,
                                   const DumpMemoryIndex& mem_index,
                                   ModuleInfo& mod) {
    if (mem_index.empty() || mod.base_of_image == 0 || mod.size_of_image < 0x100) {
        return false;
    }

    uint8_t dos_hdr[64];
    if (!mem_index.read_va(reader, mod.base_of_image, dos_hdr, sizeof(dos_hdr))) {
        return false;
    }
    if (dos_hdr[0] != 'M' || dos_hdr[1] != 'Z') {
        return false;
    }
    uint32_t pe_offset = read_u32(dos_hdr + 60);
    if (pe_offset > mod.size_of_image || pe_offset + 24 > mod.size_of_image) {
        return false;
    }

    uint8_t pe_hdr[24 + 240];
    size_t hdr_read_len = std::min<size_t>(sizeof(pe_hdr), mod.size_of_image - pe_offset);
    if (hdr_read_len < 24 + 120) {
        return false;
    }
    if (!mem_index.read_va(reader, mod.base_of_image + pe_offset, pe_hdr, hdr_read_len)) {
        return false;
    }
    if (pe_hdr[0] != 'P' || pe_hdr[1] != 'E' || pe_hdr[2] != 0 || pe_hdr[3] != 0) {
        return false;
    }

    uint16_t opt_magic = read_u16(pe_hdr + 24);
    size_t debug_dir_entry_offset = 0;
    uint32_t num_rva_and_sizes = 0;
    if (opt_magic == 0x10B) {
        // PE32: NumberOfRvaAndSizes at +92, DataDirectory at +96, Debug is index 6 (+48)
        if (hdr_read_len < 24 + 96 + 56) return false;
        num_rva_and_sizes = read_u32(pe_hdr + 24 + 92);
        debug_dir_entry_offset = 24 + 96 + 6 * 8;
    } else if (opt_magic == 0x20B) {
        // PE32+: NumberOfRvaAndSizes at +108, DataDirectory at +112, Debug is index 6 (+48)
        if (hdr_read_len < 24 + 112 + 56) return false;
        num_rva_and_sizes = read_u32(pe_hdr + 24 + 108);
        debug_dir_entry_offset = 24 + 112 + 6 * 8;
    } else {
        return false;
    }

    if (num_rva_and_sizes <= 6) {
        return false;
    }

    uint32_t debug_rva = read_u32(pe_hdr + debug_dir_entry_offset);
    uint32_t debug_size = read_u32(pe_hdr + debug_dir_entry_offset + 4);
    if (debug_rva == 0 || debug_size < 28 || debug_size > 28 * 64) {
        return false;
    }

    std::vector<uint8_t> debug_dirs(debug_size);
    if (!mem_index.read_va(reader, mod.base_of_image + debug_rva, debug_dirs.data(), debug_size)) {
        return false;
    }

    size_t entry_count = debug_size / 28;
    for (size_t i = 0; i < entry_count; ++i) {
        const uint8_t* entry = debug_dirs.data() + i * 28;
        uint32_t type = read_u32(entry + 12);
        uint32_t size_of_data = read_u32(entry + 16);
        uint32_t addr_of_raw_data = read_u32(entry + 20);
        if (type == kImageDebugTypeCodeView && addr_of_raw_data != 0 &&
            size_of_data >= 16 && size_of_data <= 4096) {
            std::vector<uint8_t> cv_buf(size_of_data);
            if (mem_index.read_va(reader, mod.base_of_image + addr_of_raw_data, cv_buf.data(), size_of_data)) {
                if (parse_codeview_record(cv_buf.data(), cv_buf.size(), mod)) {
                    return true;
                }
            }
        }
    }
    return false;
}

void build_memory_index(BinaryReader& reader,
                        uint32_t mem_rva,
                        uint32_t mem64_rva,
                        DumpMemoryIndex& index) {
    if (mem64_rva != 0) {
        uint8_t hdr[16];
        if (reader.read_at(mem64_rva, hdr, sizeof(hdr))) {
            uint64_t count = read_u64(hdr);
            uint64_t base_rva = read_u64(hdr + 8);
            if (count > 0 && count <= 1000000) {
                std::vector<uint8_t> descs(static_cast<size_t>(count) * 16);
                if (reader.read_at(static_cast<uint64_t>(mem64_rva) + 16, descs.data(), descs.size())) {
                    uint64_t cur_file_offset = base_rva;
                    for (uint64_t i = 0; i < count; ++i) {
                        uint64_t start_va = read_u64(descs.data() + i * 16);
                        uint64_t data_size = read_u64(descs.data() + i * 16 + 8);
                        index.add_range(start_va, data_size, cur_file_offset);
                        cur_file_offset += data_size;
                    }
                }
            }
        }
    }

    if (mem_rva != 0) {
        uint8_t hdr[4];
        if (reader.read_at(mem_rva, hdr, sizeof(hdr))) {
            uint32_t count = read_u32(hdr);
            if (count > 0 && count <= 1000000) {
                std::vector<uint8_t> descs(static_cast<size_t>(count) * 16);
                if (reader.read_at(static_cast<uint64_t>(mem_rva) + 4, descs.data(), descs.size())) {
                    for (uint32_t i = 0; i < count; ++i) {
                        uint64_t start_va = read_u64(descs.data() + i * 16);
                        uint32_t data_size = read_u32(descs.data() + i * 16 + 8);
                        uint32_t data_rva = read_u32(descs.data() + i * 16 + 12);
                        index.add_range(start_va, data_size, data_rva);
                    }
                }
            }
        }
    }

    index.finalize();
}

} // namespace

std::string extract_basename(const std::string& path) {
    size_t pos = path.find_last_of("\\/");
    if (pos == std::string::npos) {
        return path;
    }
    return path.substr(pos + 1);
}

std::string ModuleInfo::pe_id() const {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%08X%X", time_date_stamp, size_of_image);
    return buf;
}

bool parse_minidump(const std::string& dump_path,
                    DumpInfo& out_info,
                    std::string& error_msg,
                    const ParseOptions& options) {
    out_info = DumpInfo{};
    out_info.dump_path = dump_path;

    BinaryReader reader;
    if (!reader.open(dump_path, error_msg)) {
        return false;
    }

    // MINIDUMP_HEADER is 32 bytes
    uint8_t header[32];
    if (!reader.read_at(0, header, sizeof(header))) {
        error_msg = "File is too small to be a valid Minidump: " + dump_path;
        return false;
    }

    uint32_t sig = read_u32(header + 0);
    if (sig != kMinidumpSignature) {
        error_msg = "Invalid Minidump signature (expected 'MDMP'): " + dump_path;
        return false;
    }

    out_info.version = read_u32(header + 4);
    uint32_t num_streams = read_u32(header + 8);
    uint32_t stream_dir_rva = read_u32(header + 12);
    // header + 16 = CheckSum
    out_info.time_date_stamp = read_u32(header + 20);
    out_info.flags = read_u64(header + 24);

    if (num_streams == 0 || num_streams > 10000) {
        error_msg = "Invalid stream count in Minidump header.";
        return false;
    }

    std::vector<uint8_t> dir_buf;
    if (!reader.read_bytes(stream_dir_rva, static_cast<size_t>(num_streams) * 12, dir_buf)) {
        error_msg = "Failed to read Minidump stream directory.";
        return false;
    }

    uint32_t module_list_rva = 0;
    uint32_t module_list_size = 0;
    uint32_t unloaded_list_rva = 0;
    uint32_t unloaded_list_size = 0;
    uint32_t mem_list_rva = 0;
    uint32_t mem64_list_rva = 0;

    for (uint32_t i = 0; i < num_streams; ++i) {
        const uint8_t* entry = dir_buf.data() + i * 12;
        uint32_t stype = read_u32(entry + 0);
        uint32_t ssize = read_u32(entry + 4);
        uint32_t srva = read_u32(entry + 8);
        if (stype == kStreamModuleList) {
            module_list_rva = srva;
            module_list_size = ssize;
        } else if (stype == kStreamUnloadedModuleList) {
            unloaded_list_rva = srva;
            unloaded_list_size = ssize;
        } else if (stype == kStreamMemoryList) {
            mem_list_rva = srva;
        } else if (stype == kStreamMemory64List) {
            mem64_list_rva = srva;
        }
    }

    if (module_list_rva == 0 || module_list_size < 4) {
        error_msg = "Minidump does not contain a ModuleListStream.";
        return false;
    }

    uint8_t mod_count_buf[4];
    if (!reader.read_at(module_list_rva, mod_count_buf, 4)) {
        error_msg = "Failed to read module count.";
        return false;
    }
    uint32_t mod_count = read_u32(mod_count_buf);
    if (mod_count > 100000) {
        error_msg = "Unreasonable module count in ModuleListStream.";
        return false;
    }

    constexpr size_t kMinidumpModuleSize = 108;
    std::vector<uint8_t> mod_buf;
    if (!reader.read_bytes(static_cast<uint64_t>(module_list_rva) + 4,
                           static_cast<size_t>(mod_count) * kMinidumpModuleSize,
                           mod_buf)) {
        error_msg = "Failed to read module list entries.";
        return false;
    }

    out_info.modules.reserve(mod_count);
    bool need_memory_fallback = false;

    for (uint32_t i = 0; i < mod_count; ++i) {
        const uint8_t* m = mod_buf.data() + i * kMinidumpModuleSize;
        ModuleInfo info;
        info.base_of_image = read_u64(m + 0);
        info.size_of_image = read_u32(m + 8);
        info.checksum = read_u32(m + 12);
        info.time_date_stamp = read_u32(m + 16);
        uint32_t name_rva = read_u32(m + 20);

        // VS_FIXEDFILEINFO starts at offset 24
        uint32_t vs_sig = read_u32(m + 24);
        if (vs_sig == 0xFEEF04BD) {
            uint32_t ver_ms = read_u32(m + 32);
            uint32_t ver_ls = read_u32(m + 36);
            char ver_buf[64];
            std::snprintf(ver_buf, sizeof(ver_buf), "%u.%u.%u.%u",
                          (ver_ms >> 16) & 0xFFFF, ver_ms & 0xFFFF,
                          (ver_ls >> 16) & 0xFFFF, ver_ls & 0xFFFF);
            info.file_version = ver_buf;
        }

        uint32_t cv_size = read_u32(m + 76);
        uint32_t cv_rva = read_u32(m + 80);

        if (name_rva != 0) {
            reader.read_minidump_string(name_rva, info.full_path);
            info.module_name = extract_basename(info.full_path);
        }

        if (cv_size >= 4 && cv_size <= 65536 && cv_rva != 0) {
            std::vector<uint8_t> cv_data;
            if (reader.read_bytes(cv_rva, cv_size, cv_data)) {
                parse_codeview_record(cv_data.data(), cv_data.size(), info);
            }
        }

        if (!info.has_pdb()) {
            need_memory_fallback = true;
        }

        out_info.modules.push_back(std::move(info));
    }

    // Fallback: for modules missing CvRecord, inspect their in-memory PE Debug Directory
    if (options.fallback_pe_memory && need_memory_fallback && (mem_list_rva != 0 || mem64_list_rva != 0)) {
        DumpMemoryIndex mem_index;
        build_memory_index(reader, mem_list_rva, mem64_list_rva, mem_index);
        if (!mem_index.empty()) {
            for (auto& mod : out_info.modules) {
                if (!mod.has_pdb()) {
                    try_extract_cv_from_pe_memory(reader, mem_index, mod);
                }
            }
        }
    }

    // Optional: parse UnloadedModuleListStream
    if (options.include_unloaded && unloaded_list_rva != 0 && unloaded_list_size >= 12) {
        uint8_t hdr[12];
        if (reader.read_at(unloaded_list_rva, hdr, sizeof(hdr))) {
            uint32_t header_size = read_u32(hdr + 0);
            uint32_t entry_size = read_u32(hdr + 4);
            uint32_t entry_count = read_u32(hdr + 8);
            if (entry_size >= 24 && entry_count > 0 && entry_count <= 100000) {
                std::vector<uint8_t> ubuf;
                if (reader.read_bytes(static_cast<uint64_t>(unloaded_list_rva) + header_size,
                                      static_cast<size_t>(entry_count) * entry_size,
                                      ubuf)) {
                    out_info.unloaded_modules.reserve(entry_count);
                    for (uint32_t i = 0; i < entry_count; ++i) {
                        const uint8_t* u = ubuf.data() + i * entry_size;
                        ModuleInfo info;
                        info.base_of_image = read_u64(u + 0);
                        info.size_of_image = read_u32(u + 8);
                        info.checksum = read_u32(u + 12);
                        info.time_date_stamp = read_u32(u + 16);
                        uint32_t name_rva = read_u32(u + 20);
                        info.is_unloaded = true;
                        if (name_rva != 0) {
                            reader.read_minidump_string(name_rva, info.full_path);
                            info.module_name = extract_basename(info.full_path);
                        }
                        out_info.unloaded_modules.push_back(std::move(info));
                    }
                }
            }
        }
    }

    return true;
}

} // namespace dumpsym
