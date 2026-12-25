@echo off
setlocal
rem Standalone x64 extension for classic AMD64 WinDbg with an x86 guest.
where cl.exe >nul 2>&1 || (echo Use the VS2019 x64 Native Tools Command Prompt.& exit /b 1)
set "OUT=%~dp0out\x64\Release"
set "OBJ=%~dp0obj\KdPresence"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%OBJ%" mkdir "%OBJ%"
cl /nologo /LD /O2 /MD /EHsc /std:c++17 /W4 /Fo"%OBJ%\KdPresence.obj" "%~dp0src\KdPresence.cpp" /link /machine:X64 /out:"%OUT%\ExdiKd.dll" /implib:"%OBJ%\ExdiKd.lib"
exit /b %ERRORLEVEL%
