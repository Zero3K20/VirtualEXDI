@echo off
setlocal
set "PLAT=%~1"
if not defined PLAT set "PLAT=x64"
set "CONF=%~2"
if not defined CONF set "CONF=Release"
if /i "%PLAT%"=="x64" (set "REG=%SystemRoot%\System32\regsvr32.exe") else if /i "%PLAT%"=="Win32" (set "REG=%SystemRoot%\SysWOW64\regsvr32.exe") else (echo Use x64 or Win32& exit /b 2)
if /i "%PLAT%"=="x64" if exist "%SystemRoot%\Sysnative\regsvr32.exe" set "REG=%SystemRoot%\Sysnative\regsvr32.exe"
set "PROXY=%~dp0out\%PLAT%\%CONF%\ExdiVBoxProxy.dll"
set "DLL=%~dp0out\%PLAT%\%CONF%\ExdiVBox.dll"
if not exist "%PROXY%" (echo Build the proxy DLL first: "%PROXY%"& exit /b 1)
if not exist "%DLL%" (echo Build the EXDI DLL first: "%DLL%"& exit /b 1)
"%REG%" "%PROXY%"
if errorlevel 1 exit /b %ERRORLEVEL%
"%REG%" "%DLL%"
exit /b %ERRORLEVEL%
