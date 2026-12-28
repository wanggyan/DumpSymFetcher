# DumpSymFetcher

Windows 原生 C++17 程序，直接解析 Minidump (`.dmp`) 文件并多线程自动拉取匹配的 PDB 符号文件与可选的 PE 二进制文件（`.dll`/`.exe`/`.sys`），生成标准 SymStore 目录供 WinDbg / Visual Studio 直接使用。

## 核心特性

- **零外部依赖、单文件独立 exe**：仅依赖 Windows 系统自带 `winhttp.dll`、`setupapi.dll`、`shell32.dll`，默认静态链接 MSVC 运行时 (`/MT`)，编译后单 exe 可直接拷贝到任意 Windows 机器运行。
- **完整 Minidump 解析**：
  - 支持大型 Full Dump（>4GB，`Memory64ListStream` / `MemoryListStream`）。
  - 解析 `ModuleListStream` 及可选的 `UnloadedModuleListStream`。
  - 支持 PDB 7.0 (`RSDS`: GUID + Age) 与 PDB 2.0 (`NB10`: Signature + Age)。
  - 当模块的 `CvRecord` 为空时，自动回退读取转储内存中的 PE Debug Directory 提取 CodeView 信息。
- **多源符号服务器支持**：
  - 微软官方符号服务器（默认 `https://msdl.microsoft.com/download/symbols`，完整支持跨域名 HTTPS 重定向到 Azure CDN）。
  - 内网 HTTP / HTTPS 符号服务器（标准 SymStore 格式，支持 `--insecure` 跳过内网自签名证书校验）。
  - 本地目录与内网 UNC 共享符号库（`\\server\symbols`，自动识别 2-tier `index2.txt` 结构）。
  - 自动解析环境变量 `_NT_SYMBOL_PATH`（支持 `srv*`、`symsrv*`、`cache*` 与分号多路径）。
- **压缩包与指针重定向**：
  - 自动回退拉取压缩符号（`.pd_` / `.dl_` / `.ex_`）并通过 Windows 原生 `SetupAPI` 自动解压 CAB / LZ 格式。
  - 支持 SymStore `file.ptr`（包括 `PATH:` 重定向）。
- **并发下载与过滤**：
  - 多线程并发下载、临时文件原子落盘、本地缓存命中自动跳过、失败重试与代理支持。
  - 支持 `--pe` / `--pe-only` 拉取 PE 模块，`--include` / `--exclude` 通配符过滤，`--skip-system` 跳过系统 DLL，以及 `--list` 预览和 `--report` 导出 CSV/JSON 报告。

## 编译方式（Windows）

### 方式一：一键脚本（推荐）

确保已安装 Visual Studio 2019/2022（含 C++ 桌面开发工具）和 CMake，在项目目录下直接运行：

```bat
build_windows.bat
```

生成的独立可执行文件位于：`build\Release\DumpSymFetcher.exe`

### 方式二：手动 CMake 命令

```bat
cmake -S . -B build -A x64 -DSTATIC_RUNTIME=ON
cmake --build build --config Release --parallel
```

也可以在 Visual Studio 中直接通过 **打开本地文件夹** 打开 `DumpSymFetcher` 目录进行 CMake 编译和调试。

## 使用示例

```bat
REM 1. 仅查看 dump 中需要拉取的符号列表（不下载）
DumpSymFetcher.exe crash.dmp --list

REM 2. 使用默认微软符号服务器（或 _NT_SYMBOL_PATH）拉取所有 PDB 到 C:\Symbols
DumpSymFetcher.exe crash.dmp -o C:\Symbols

REM 3. 先查内网符号库，未命中再查微软官方符号服务器，同时拉取 PE 模块 (DLL/EXE)
DumpSymFetcher.exe crash.dmp ^
  -s \\my-server\symbols ^
  -s http://sym.example.com/symbols ^
  -s https://msdl.microsoft.com/download/symbols ^
  --pe -j 12 -o D:\SymCache

REM 4. 仅拉取自家业务模块（跳过 Windows 系统 DLL，并按通配符过滤）
DumpSymFetcher.exe crash.dmp ^
  --skip-system --include "MyApp*" --include "MyCore*" ^
  -s http://sym.example.com/symbols -o D:\AppSymbols

REM 5. 无法使用代理时开启大文件多连接分片加速 + 断点续传（默认关闭）
DumpSymFetcher.exe crash.dmp --chunks 4 --resume -j 4

REM 6. 跳过超过 20MB 的超大远程符号，并导出结果报告（支持 .json 或 .csv）
DumpSymFetcher.exe crash.dmp --max-size 20M --report result.json
```

拉取完成后，在 WinDbg / Visual Studio 中直接将符号路径设置为：

```text
srv*C:\Symbols
```

## 命令行参数一览

| 参数 | 说明 |
| --- | --- |
| `-o, --output <dir>` | 本地符号缓存输出目录（默认使用 `_NT_SYMBOL_PATH` 中的下游缓存目录，未设置时默认 `%PROGRAMDATA%\Dbg\sym`，与 WinDbg 默认符号目录一致） |
| `-s, --server <url\|path>` | 符号服务器地址（HTTP/HTTPS/UNC/本地路径/`srv*`），可重复指定多个按优先级查询 |
| `--no-env` | 忽略 `_NT_SYMBOL_PATH` 环境变量 |
| `--pe` | 除 PDB 外，同时拉取 PE 二进制文件（`.dll`/`.exe`/`.sys`） |
| `--pe-only` | 仅拉取 PE 二进制文件 |
| `--include-unloaded` | 包含 dump 中的已卸载模块（配合 `--pe` 使用） |
| `--include <glob>` | 仅处理匹配通配符的模块/PDB（不区分大小写，可多次指定） |
| `--exclude <glob>` | 排除匹配通配符的模块/PDB（可多次指定） |
| `--skip-system` | 跳过 Windows 系统目录模块（`System32`/`SysWOW64`/`WinSxS`/`Microsoft.NET` 等） |
| `--only-system` | 仅处理 Windows 系统目录模块 |
| `-j, --jobs <N>` | 并发下载线程数（默认 `8`） |
| `--chunks <N>` | 大文件 HTTP `Range` 分片连接数（默认 `1` 关闭；无代理直连慢时建议 `--chunks 4`，不支持 `Range` 自动回退） |
| `--chunk-threshold <size>` | 触发 `--chunks` 分片下载的最小文件大小（默认 `4M`） |
| `--resume` | 开启断点续传（默认关闭；保留 `.part`/`.dpart` 临时文件以便中断后继续） |
| `--max-size <size>` | 跳过大于指定大小的远程文件，如 `20M`（默认不限制） |
| `--timeout <sec>` | HTTP 请求超时秒数（默认 `30`） |
| `--retries <N>` | 瞬时网络错误重试次数（默认 `2`） |
| `--proxy <url>` | 指定 HTTP 代理（如 `http://127.0.0.1:7890`）；默认自动读取系统代理 |
| `--insecure` | 忽略 HTTPS 证书校验错误（适用于内网自签名证书） |
| `--flat` | 平铺输出到 `<output>/<filename>` 而非 SymStore 层级目录 |
| `--force` | 强制重新下载，忽略本地已存在缓存 |
| `--list, --dry-run` | 仅解析 dump 并列出所需符号，不执行下载 |
| `--report <file>` | 导出下载结果明细到 `.json` 或 `.csv` 文件 |
| `-v, --verbose` | 输出详细请求 URL 与状态日志 |

## 目录结构

```text
DumpSymFetcher/
├── CMakeLists.txt           # CMake 构建配置
├── build_windows.bat        # Windows MSVC 一键编译脚本
├── README.md                # 使用说明
├── src/
│   ├── minidump_parser.h/cpp # 跨平台 Minidump + CodeView + PE Debug Directory 解析器
│   ├── sym_path.h/cpp        # _NT_SYMBOL_PATH 解析、SymStore 路径生成与通配符过滤器
│   ├── downloader.h          # 下载器接口定义
│   ├── downloader_win.cpp    # Windows WinHTTP + UNC + file.ptr + SetupAPI CAB 解压实现
│   ├── thread_pool.h         # C++17 线程池
│   └── main.cpp              # CLI 入口、多线程调度、进度展示与报告导出
└── tests/
    └── test_parser.cpp       # 解析器与路径规则单元测试（支持传入真实 .dmp 验证）
```
