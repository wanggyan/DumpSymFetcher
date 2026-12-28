cmake_minimum_required(VERSION 3.16)
project(DumpSymFetcher VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Core cross-platform library (Minidump parser + SymStore path & filtering)
add_library(dumpsym_core STATIC
    src/minidump_parser.cpp
    src/minidump_parser.h
    src/sym_path.cpp
    src/sym_path.h
)

target_include_directories(dumpsym_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

if(MSVC)
    target_compile_options(dumpsym_core PRIVATE /W4 /utf-8 /permissive-)
    target_compile_definitions(dumpsym_core PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN)
else()
    target_compile_options(dumpsym_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Main Windows executable
if(WIN32)
    add_executable(DumpSymFetcher
        src/main.cpp
        src/downloader.h
        src/downloader_win.cpp
        src/progress_ui.h
        src/thread_pool.h
    )
    target_link_libraries(DumpSymFetcher PRIVATE
        dumpsym_core
        winhttp
        setupapi
        shell32
    )
    if(MSVC)
        target_compile_options(DumpSymFetcher PRIVATE /W4 /utf-8 /permissive-)
        target_compile_definitions(DumpSymFetcher PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE)
        # Optional: static CRT for fully standalone exe with no VC++ redistributable dependency
        option(STATIC_RUNTIME "Link MSVC CRT statically (/MT) for standalone exe" ON)
        if(STATIC_RUNTIME)
            set_property(TARGET dumpsym_core PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
            set_property(TARGET DumpSymFetcher PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        endif()
    else()
        target_compile_options(DumpSymFetcher PRIVATE -Wall -Wextra)
        target_compile_definitions(DumpSymFetcher PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE)
    endif()
endif()

# Cross-platform parser unit/integration test
option(BUILD_TESTS "Build parser tests" ON)
if(BUILD_TESTS)
    add_executable(test_parser tests/test_parser.cpp)
    target_link_libraries(test_parser PRIVATE dumpsym_core)
    if(MSVC)
        target_compile_options(test_parser PRIVATE /W4 /utf-8 /permissive-)
        target_compile_definitions(test_parser PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
        if(STATIC_RUNTIME)
            set_property(TARGET test_parser PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        endif()
    else()
        target_compile_options(test_parser PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endif()
