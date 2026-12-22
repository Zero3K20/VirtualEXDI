@echo off
setlocal EnableExtensions
rem Usage: build-proxy.cmd [x64|Win32] [Release|Debug]
set "PLAT=%~1"
if not defined PLAT set "PLAT=x64"
set "CONF=%~2"
if not defined CONF set "CONF=Release"
if /i "%PLAT%"=="x64" (set "MIDLENV=x64" & set "MACHINE=X64") else if /i "%PLAT%"=="Win32" (set "MIDLENV=win32" & set "MACHINE=X86") else (echo Use x64 or Win32& exit /b 2)
where midl.exe >nul 2>&1 || (echo MIDL not found. Open a VS 2019 Developer Command Prompt.& exit /b 1)
where cl.exe >nul 2>&1 || (echo CL not found. Open a VS 2019 Developer Command Prompt.& exit /b 1)
set "OUT=%~dp0out\%PLAT%\%CONF%"
set "OBJ=%~dp0obj\Proxy\%PLAT%\%CONF%"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%OBJ%" mkdir "%OBJ%"
midl /nologo /env %MIDLENV% /robust /Oicf /h "%OBJ%\ExdiLegacyProxy_h.h" /iid "%OBJ%\ExdiLegacyProxy_i.c" /proxy "%OBJ%\ExdiLegacyProxy_p.c" /dlldata "%OBJ%\dlldata.c" "%~dp0ExdiLegacyProxy.idl"
if errorlevel 1 exit /b %ERRORLEVEL%
set "PROXYID=/DPROXY_CLSID_IS={0xD2F8C2A0,0x9A7B,0x4B53,{0xA4,0xD8,0x4A,0x11,0xC2,0xA5,0xE9,0x03}}"
cl /nologo /c /O2 /MD /DWIN32 /D_WIN32_WINNT=0x0601 /DREGISTER_PROXY_DLL /DDllGetClassObject=ExdiMidlGetClassObject %PROXYID% /Fo"%OBJ%\dlldata.obj" "%OBJ%\dlldata.c"
if errorlevel 1 exit /b %ERRORLEVEL%
cl /nologo /c /O2 /MD /DWIN32 /D_WIN32_WINNT=0x0601 /DREGISTER_PROXY_DLL %PROXYID% /Fo"%OBJ%\ExdiLegacyProxy_p.obj" "%OBJ%\ExdiLegacyProxy_p.c"
if errorlevel 1 exit /b %ERRORLEVEL%
cl /nologo /c /O2 /MD /DWIN32 /D_WIN32_WINNT=0x0601 /Fo"%OBJ%\ExdiLegacyProxy_i.obj" "%OBJ%\ExdiLegacyProxy_i.c"
if errorlevel 1 exit /b %ERRORLEVEL%
cl /nologo /c /O2 /MD /EHsc /std:c++17 /DWIN32 /D_WIN32_WINNT=0x0601 /Fo"%OBJ%\ProxyAutoReady.obj" "%~dp0src\ProxyAutoReady.cpp"
if errorlevel 1 exit /b %ERRORLEVEL%
link /nologo /dll /machine:%MACHINE% /out:"%OUT%\ExdiVBoxProxy.dll" /def:"%~dp0ExdiVBoxProxy.def" "%OBJ%\dlldata.obj" "%OBJ%\ExdiLegacyProxy_p.obj" "%OBJ%\ExdiLegacyProxy_i.obj" "%OBJ%\ProxyAutoReady.obj" rpcrt4.lib rpcns4.lib uuid.lib advapi32.lib shell32.lib
exit /b %ERRORLEVEL%
