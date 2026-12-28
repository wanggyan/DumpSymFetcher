#include "minidump_parser.h"
#include "sym_path.h"

#include <cassert>
#include <iostream>
#include <string>

static void test_sym_path_parsing() {
    auto p1 = dumpsym::parse_nt_symbol_path(
        "srv*C:\\Symbols*https://msdl.microsoft.com/download/symbols;\\\\nas\\symbols;http://sym.example.com/pdb/");
    assert(p1.downstream_cache == "C:\\Symbols");
    assert(p1.sources.size() == 4);
    assert(p1.sources[0].kind == dumpsym::SymbolSourceKind::LocalOrUnc);
    assert(p1.sources[0].location == "C:\\Symbols");
    assert(p1.sources[1].kind == dumpsym::SymbolSourceKind::HttpServer);
    assert(p1.sources[1].location == "https://msdl.microsoft.com/download/symbols");
    assert(p1.sources[2].kind == dumpsym::SymbolSourceKind::LocalOrUnc);
    assert(p1.sources[2].location == "\\\\nas\\symbols");
    assert(p1.sources[3].kind == dumpsym::SymbolSourceKind::HttpServer);
    assert(p1.sources[3].location == "http://sym.example.com/pdb");

    auto p2 = dumpsym::parse_nt_symbol_path("cache*D:\\SymCache;symsrv*symsrv.dll**https://msdl.microsoft.com/download/symbols");
    assert(p2.downstream_cache == "D:\\SymCache");
    assert(p2.sources.size() == 2);

    assert(dumpsym::make_symstore_relpath("wntdll.pdb", "B313ED985D88EFDA1E0616ECAFF5D5C21") ==
           "wntdll.pdb/B313ED985D88EFDA1E0616ECAFF5D5C21/wntdll.pdb");
    assert(dumpsym::make_compressed_filename("wntdll.pdb") == "wntdll.pd_");
    assert(dumpsym::make_compressed_filename("ntdll.dll") == "ntdll.dl_");
    assert(dumpsym::make_symstore_tier2_relpath("wntdll.pdb", "ABC1") == "wn/wntdll.pdb/ABC1/wntdll.pdb");

    assert(dumpsym::wildcard_match_ci("MyApp*", "MyApp_x86.exe"));
    assert(dumpsym::wildcard_match_ci("*.pdb", "wntdll.PDB"));
    assert(!dumpsym::wildcard_match_ci("kernel*", "ntdll.dll"));

    dumpsym::ModuleInfo sys_mod;
    sys_mod.full_path = "C:\\Windows\\System32\\ntdll.dll";
    sys_mod.module_name = "ntdll.dll";
    assert(dumpsym::is_windows_system_module(sys_mod));

    dumpsym::ModuleInfo app_mod;
    app_mod.full_path = "D:\\Apps\\MyApp\\MyApp_x86.exe";
    app_mod.module_name = "MyApp_x86.exe";
    assert(!dumpsym::is_windows_system_module(app_mod));

    dumpsym::ModuleFilter filter;
    filter.skip_system = true;
    assert(!filter.matches(sys_mod));
    assert(filter.matches(app_mod));

    std::cout << "[PASS] sym_path & filter unit tests\n";
}

int main(int argc, char* argv[]) {
    test_sym_path_parsing();

    if (argc >= 2) {
        std::string dump_path = argv[1];
        dumpsym::DumpInfo info;
        dumpsym::ParseOptions opts;
        opts.include_unloaded = true;
        opts.fallback_pe_memory = true;
        std::string err;

        bool ok = dumpsym::parse_minidump(dump_path, info, err, opts);
        if (!ok) {
            std::cerr << "[FAIL] parse_minidump failed: " << err << "\n";
            return 1;
        }

        size_t with_pdb = 0;
        size_t non_sys = 0;
        for (const auto& m : info.modules) {
            if (m.has_pdb()) ++with_pdb;
            if (!dumpsym::is_windows_system_module(m)) ++non_sys;
        }

        std::cout << "[PASS] Parsed dump: " << dump_path << "\n"
                  << "  Loaded modules  : " << info.modules.size() << "\n"
                  << "  With PDB (CV)   : " << with_pdb << "\n"
                  << "  Non-system mods : " << non_sys << "\n"
                  << "  Unloaded modules: " << info.unloaded_modules.size() << "\n\n";

        std::cout << "Sample non-system modules:\n";
        size_t shown = 0;
        for (const auto& m : info.modules) {
            if (!dumpsym::is_windows_system_module(m)) {
                std::cout << "  - " << m.module_name << " (ver=" << m.file_version
                          << ", PE=" << m.pe_id() << ")";
                if (m.has_pdb()) {
                    std::cout << " -> PDB: " << dumpsym::make_symstore_relpath(m.pdb_name, m.pdb_id);
                } else {
                    std::cout << " -> [no PDB]";
                }
                std::cout << "\n";
                if (++shown >= 15) break;
            }
        }
    }
    return 0;
}
