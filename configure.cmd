@echo off
setlocal
rem Run elevated once for the COM surrogate. Usage: configure.cmd x86 1234 [logfile] ["vm-name"]
rem Change only the proxy startup behavior: configure.cmd --auto-resume 0 or 1
set "KEY=HKLM\SOFTWARE\ExdiVBox"
if /i "%~1"=="--debug-output" goto debugOutput
if /i "%~1"=="--auto-resume" goto autoResume
if /i "%~1"=="--user-print" goto userPrint
if /i "%~1"=="--kd-presence" goto kdPresence
if /i "%~1"=="--kd-retries" goto kdRetries
if /i "%~1"=="--auto-launch" goto autoLaunch
set "ARCH=%~1"
if not defined ARCH set "ARCH=x86"
if /i not "%ARCH%"=="x86" if /i not "%ARCH%"=="x64" (echo Guest architecture must be x86 or x64.& exit /b 2)
if /i "%ARCH%"=="x86" set "ARCH=x86"
if /i "%ARCH%"=="x64" set "ARCH=x64"
set "PORT=%~2"
if not defined PORT set "PORT=1234"
set "LOG=%~3"
if not defined LOG set "LOG=%~dp0exdivbox.log"
set "VM=%~4"
if not defined VM goto settings
set "VBOXCONFIG=%~dp0out\x64\Release\VBoxConfig.exe"
if not exist "%VBOXCONFIG%" (echo VBoxConfig.exe not found. Build the solution first.& exit /b 1)
"%VBOXCONFIG%" "%VM%" "%PORT%"
if errorlevel 1 exit /b 1
:settings
call :setSetting EXDIVBOX_ARCH "%ARCH%" || exit /b 1
call :setSetting EXDIVBOX_PORT "%PORT%" || exit /b 1
call :setSetting EXDIVBOX_CACHE "0" || exit /b 1
call :setSetting EXDIVBOX_RSP_TRACE "0" || exit /b 1
call :setSetting EXDIVBOX_LOG "%LOG%" || exit /b 1
call :setSetting EXDIVBOX_VM "%VM%" || exit /b 1
if not defined VM (
    echo Using automatic VM detection. Existing VirtualBox GDB settings left unchanged.
    exit /b 0
)
echo ExdiVBox configured: guest=%ARCH%, GDB port=%PORT%, log=%LOG%, VM=%VM%
exit /b 0

:debugOutput
set "SOURCE=%~2"
if /i "%SOURCE%"=="buffer" goto saveOutput
if /i "%SOURCE%"=="off" goto saveOutput
if /i "%SOURCE:~0,9%"=="\\.\pipe\" if not "%SOURCE:~9%"=="" goto saveOutput
echo Usage: configure.cmd --debug-output buffer, off, or "\\.\pipe\ReactOSDebug"
exit /b 2

:saveOutput
call :setSetting EXDIVBOX_DEBUG_OUTPUT "%SOURCE%" || exit /b 1
echo Restart WinDbg to apply the new kernel output setting.
exit /b 0

:autoLaunch
set "WATCH=%~dp0out\x64\Release\VBoxAutoLaunch.exe"
if not exist "%WATCH%" (echo Build x64 Release first.& exit /b 1)
if "%~2"=="" (echo Usage: configure.cmd --auto-launch "path-to-windbg.exe" or off& exit /b 2)
if /i "%~2"=="off" (
    "%WATCH%" --disable
) else (
    "%WATCH%" --enable "%~f2"
)
if errorlevel 1 exit /b 1
echo WinDbg auto-launch setting updated for this Windows user.
exit /b 0

:userPrint
set "USERPORT=%~2"
if not defined USERPORT goto badUserPrint
echo(%USERPORT%| findstr /r /x "[1-9][0-9]*" >nul || goto badUserPrint
if not "%~4"=="" goto badUserPrint
if not "%USERPORT:~5%"=="" goto badUserPrint
if %~2 GTR 65535 goto badUserPrint
if /i "%~3"=="off" goto saveUserPrint
echo(%~3| findstr /r /x "[0-7][0-9A-Fa-f]*" >nul || goto badUserPrint
set "SITE=%~3"
if "%SITE:~7,1%"=="" goto badUserPrint
if "%SITE:~0,4%"=="0000" goto badUserPrint
if not "%SITE:~8%"=="" goto badUserPrint
:saveUserPrint
call :setSetting EXDIVBOX_USER_PRINT_%~2 "%~3" || exit /b 1
echo User DbgPrint setting saved for port %~2. Takes effect on the next g.
exit /b 0
:badUserPrint
echo Usage: configure.cmd --user-print PORT XXXXXXXX or off
exit /b 2

:kdPresence
if not "%~2"=="0" if not "%~2"=="1" (echo Usage: configure.cmd --kd-presence 0 or 1& exit /b 2)
call :setSetting EXDIVBOX_KD_PRESENCE "%~2" || exit /b 1
echo Experimental x86 KD presence emulation=%~2. Restart WinDbg to apply.
exit /b 0

:kdRetries
if not "%~2"=="0" if not "%~2"=="1" (echo Usage: configure.cmd --kd-retries 0 or 1& exit /b 2)
call :setSetting EXDIVBOX_KD_RETRIES "%~2" || exit /b 1
echo ReactOS KD retry reduction=%~2. Restart WinDbg to apply.
exit /b 0

:autoResume
if not "%~2"=="0" if not "%~2"=="1" (echo Usage: configure.cmd --auto-resume 0 or 1& exit /b 2)
call :setSetting EXDIVBOX_AUTO_RESUME "%~2" || exit /b 1
echo ExdiVBox WinDbg auto-resume=%~2. Restart WinDbg to apply.
exit /b 0

:setSetting
if defined ProgramFiles(x86) (
    reg add "%KEY%" /v "%~1" /t REG_SZ /d "%~2" /f /reg:64 >nul || exit /b 1
    reg add "%KEY%" /v "%~1" /t REG_SZ /d "%~2" /f /reg:32 >nul || exit /b 1
) else (
    reg add "%KEY%" /v "%~1" /t REG_SZ /d "%~2" /f >nul || exit /b 1
)
exit /b 0
