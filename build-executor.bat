@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

if not exist bin\windows_amd64\build-revision.txt (
    echo Missing bin\windows_amd64\build-revision.txt
    echo Run build-linux-windows.sh on the Linux host first.
    exit /b 1
)
set /p REV=<bin\windows_amd64\build-revision.txt
if "%REV%"=="" exit /b 1

if not exist bin\windows_amd64 mkdir bin\windows_amd64

echo === building syz-executor.exe at %REV%
cl /nologo /std:c++17 /EHsc /O2 /MT ^
    /DGOOS_windows=1 /DGOARCH_amd64=1 /DHOSTGOOS_linux=1 ^
    /DGIT_REVISION#\"%REV%\" ^
    executor\executor.cc ^
    /Febin\windows_amd64\syz-executor.exe ^
    kernel32.lib user32.lib gdi32.lib winspool.lib comdlg32.lib advapi32.lib ^
    shell32.lib ole32.lib oleaut32.lib uuid.lib odbc32.lib odbccp32.lib ^
    winmm.lib rpcrt4.lib crypt32.lib imm32.lib urlmon.lib winscard.lib ^
    opengl32.lib mpr.lib ws2_32.lib bcrypt.lib ncrypt.lib synchronization.lib ^
    rpcns4.lib mswsock.lib mincore.lib msimg32.lib lz32.lib
if errorlevel 1 exit /b 1

set EXEREV=
for /f "tokens=4" %%v in ('bin\windows_amd64\syz-executor.exe version') do set EXEREV=%%v
if not "%EXEREV%"=="%REV%" (
    echo Executor revision %EXEREV% does not match %REV%
    exit /b 1
)
echo === syz-executor.exe built and verified at %REV%
exit /b 0
