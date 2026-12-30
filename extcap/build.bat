@echo off
rem Build the Wireshark extcap with MSVC. The pragma comment(lib, ...) lines
rem in rp2040_usb_sniffer_extcap.c link advapi32/setupapi/cfgmgr32; lz4.c is vendored
rem upstream and compiled here so the extcap is self-contained.
call "D:\tools\msvs\buildtools\VC\Auxiliary\Build\vcvars64.bat" >nul

cd /d "%~dp0"

cl /nologo /W3 /O2 /MD /c rp2040_usb_sniffer_extcap.c ws_getopt.c fifo.c lz4_wrap.c
if errorlevel 1 goto :fail

cl /nologo /W3 /O2 /MD rp2040_usb_sniffer_extcap.obj ws_getopt.obj fifo.obj lz4_wrap.obj /Fe:rp2040_usb_sniffer_extcap.exe
if errorlevel 1 goto :fail

del rp2040_usb_sniffer_extcap.obj ws_getopt.obj fifo.obj lz4_wrap.obj

echo Built rp2040_usb_sniffer_extcap.exe
exit /b 0

:fail
echo Build failed.
exit /b 1