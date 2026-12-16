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
set "DLL=%~dp0out\%PLAT%\Release\ExdiVBox.dll"
if not exist "%DLL%" (echo Build the Release DLL first.& exit /b 1)
rem Legacy EXDI syntax. The COM class must have been registered using register.cmd.
"%~1" -v -kx "exdi:clsid={A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821}"
exit /b %ERRORLEVEL%
