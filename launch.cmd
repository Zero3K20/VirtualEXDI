@echo off
setlocal
rem Usage: launch.cmd "C:\Debuggers\windbg.exe" x86 x64 1234
rem Args: WinDbg executable, guest architecture, DLL architecture, GDB port
if "%~1"=="" (echo Usage: launch.cmd "path-to-windbg.exe" [x86^|x64 guest] [Win32^|x64 DLL] [port]& exit /b 2)
if not exist "%~1" (echo WinDbg executable not found.& exit /b 1)
set "EXDIVBOX_ARCH=%~2"
if not defined EXDIVBOX_ARCH set "EXDIVBOX_ARCH=x86"
set "PLAT=%~3"
if not defined PLAT set "PLAT=x64"
set "EXDIVBOX_PORT=%~4"
if not defined EXDIVBOX_PORT set "EXDIVBOX_PORT=1234"
if not defined EXDIVBOX_LOG set "EXDIVBOX_LOG=%~dp0exdivbox.log"
if /i "%EXDIVBOX_ARCH%"=="x64" goto amd64
set "DLL=%~dp0out\%PLAT%\Release\ExdiVBox.dll"
if not exist "%DLL%" (echo Build the Release DLL first.& exit /b 1)
rem Kd=Ioctl is the legacy dbgeng mode that asks EXDI for DBGKD_GET_VERSION64.
rem The server discovers the block via the x86 boot-processor KPCR.
"%~1" -kx "exdi:clsid={A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821},Kd=Ioctl"
exit /b %ERRORLEVEL%

:amd64
if /i not "%PLAT%"=="x64" (echo Use an x64 build for AMD64 guests.& exit /b 2)
set "BRIDGE=%~dp0out\x64\Release\VBoxKd64.exe"
if not exist "%BRIDGE%" (echo Build the x64 Release solution first.& exit /b 1)
"%BRIDGE%" "%~1" "%EXDIVBOX_PORT%"
exit /b %ERRORLEVEL%
