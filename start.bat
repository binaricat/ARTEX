@echo off
rem ARTEX supervisor script (Windows). ASCII-only on purpose: cmd.exe mis-parses
rem batch files that contain UTF-8 multibyte text together with "chcp 65001"
rem (the parser re-seeks by byte offset and lands inside comment lines, which
rem used to make this script run comment fragments and exit with code 9009).
rem
rem Usage:
rem   start.bat                  run in foreground (Ctrl-C to stop)
rem   start.bat -addr :9000      extra args are passed through to artex.exe
rem
rem It only does one thing: keep artex.exe running.
rem   exit 0   -> clean stop, leave the loop
rem   exit 75  -> restart requested by the app ("update" / "rollback"), rerun now
rem   other    -> crash, rerun with backoff (1 -> 2 -> 4 ... capped at 60 s)

setlocal enabledelayedexpansion
cd /d "%~dp0"

rem Full path on purpose: with NoDefaultCurrentDirectoryInExePath set (hardened
rem environments), cmd refuses to resolve a bare exe name from the CWD.
set "BIN=%~dp0artex.exe"
if not exist "%BIN%" (
	echo [artex] cannot find %BIN% 1>&2
	exit /b 1
)

set "RESTART_CODE=75"
set "MAX_DELAY=60"
set /a delay=1

:loop
"%BIN%" %*
set "code=!ERRORLEVEL!"

if "!code!"=="0" (
	echo [artex] exited normally
	exit /b 0
)

if "!code!"=="%RESTART_CODE%" (
	rem update/rollback staged: artex finishes the swap on next start.
	echo [artex] restart requested ^(apply new version^)...
	set /a delay=1
	goto loop
)

echo [artex] abnormal exit ^(code=!code!^), restarting in !delay!s 1>&2
rem timeout fails in redirected consoles; use ping as a sleep fallback.
set /a pings=!delay!+1
ping -n !pings! 127.0.0.1 >nul 2>&1
set /a delay=!delay!*2
if !delay! gtr %MAX_DELAY% set /a delay=%MAX_DELAY%
goto loop
