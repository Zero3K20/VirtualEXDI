@echo off
setlocal
rem Use a Visual Studio 2019 Developer Command Prompt.
set "PLAT=%~1"
set "CONF=%~2"
if not defined PLAT set "PLAT=x64"
if not defined CONF set "CONF=Release"
if /i not "%PLAT%"=="x64" if /i not "%PLAT%"=="Win32" (echo Use x64 or Win32& exit /b 2)
if /i not "%CONF%"=="Release" if /i not "%CONF%"=="Debug" (echo Use Release or Debug& exit /b 2)
where msbuild.exe >nul 2>&1 || (echo Open a VS 2019 Developer Command Prompt.& exit /b 1)
msbuild "%~dp0ExdiVBox.sln" /m /t:Build /p:Configuration=%CONF% /p:Platform=%PLAT% /verbosity:minimal
exit /b %ERRORLEVEL%
