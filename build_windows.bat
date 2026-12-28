@echo off
setlocal enabledelayedexpansion

echo === Building DumpSymFetcher (Release x64) ===

set "CMAKE_EXE="

where cmake >nul 2>&1
if not errorlevel 1 (
    set "CMAKE_EXE=cmake"
)

if not defined CMAKE_EXE (
    if exist "C:\Program Files\CMake\bin\cmake.exe" (
        set "CMAKE_EXE=C:\Program Files\CMake\bin\cmake.exe"
    )
)

if not defined CMAKE_EXE (
    set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
    if exist "!VSWHERE!" (
        for /f "usebackq delims=" %%i in (`"!VSWHERE!" -latest -products * -property installationPath`) do (
            if exist "%%i\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe" (
                set "CMAKE_EXE=%%i\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
            )
        )
    )
)

if not defined CMAKE_EXE (
    echo [ERROR] CMake not found in PATH or Visual Studio installation.
    echo         Please install CMake ^(https://cmake.org/^) or add Visual Studio "C++ CMake tools for Windows".
    exit /b 1
)

echo Using CMake: !CMAKE_EXE!

"!CMAKE_EXE!" -S "%~dp0." -B "%~dp0build" -A x64 -DSTATIC_RUNTIME=ON
if errorlevel 1 (
    echo [ERROR] CMake configure failed.
    exit /b 1
)

"!CMAKE_EXE!" --build "%~dp0build" --config Release --parallel
if errorlevel 1 (
    echo [ERROR] Build failed.
    exit /b 1
)

echo.
echo [OK] Build succeeded:
echo   Executable : %~dp0build\Release\DumpSymFetcher.exe
echo   Parser Test: %~dp0build\Release\test_parser.exe
endlocal
